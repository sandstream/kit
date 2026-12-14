/**
 * Code-loading environment variables in the agent's environment.
 *
 * One exported variable can put a file inside every process of a runtime, the agent included:
 *   BUN_OPTIONS / NODE_OPTIONS  - `--preload`, `--require`/`-r`, `--import`, `--loader`
 *   LD_PRELOAD                  - shared libraries the dynamic linker loads first (Linux)
 *   DYLD_INSERT_LIBRARIES       - the same on macOS
 * That reaches past every install and plugin gate: nothing is installed, a line is exported.
 *
 * kit cannot tell a preload the user chose from one a package or an agent planted, so this only
 * names what is loaded and from where. It reads the given environment and the `env` block of Claude
 * Code's settings files; it never reads or runs the loaded file.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { claudeConfigHome } from "./claude-config-home.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedPositionOrLabels,
  type FindingSeverity,
} from "./reported-source-evidence.js";

const LOADER_FLAGS = new Set([
  "--preload",
  "--require",
  "-r",
  "--import",
  "--loader",
  "--experimental-loader",
]);
const OPTION_VARS = ["BUN_OPTIONS", "NODE_OPTIONS"];
const LIBRARY_VARS: { name: string; split: RegExp }[] = [
  { name: "LD_PRELOAD", split: /[\s:]+/ }, // ld.so accepts spaces or colons
  { name: "DYLD_INSERT_LIBRARIES", split: /:+/ },
];

export interface PreloadFinding {
  variable: string;
  loads: string[];
}

const QUOTES = new Set(["'", '"']);

function unquote(s: string): string {
  const q = s[0];
  return s.length > 1 && QUOTES.has(q) && s.endsWith(q) ? s.slice(1, -1) : s;
}

/** Files a `BUN_OPTIONS`/`NODE_OPTIONS` value loads, in both `--flag=x` and `--flag x` forms. */
export function loadedByOptions(value: string): string[] {
  const tokens = value.split(/\s+/).filter(Boolean).map(unquote);
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    const eq = t.indexOf("=");
    if (eq > 0 && LOADER_FLAGS.has(t.slice(0, eq))) out.push(unquote(t.slice(eq + 1)));
    else if (LOADER_FLAGS.has(t) && i + 1 < tokens.length) out.push(tokens[++i]);
  }
  return out.filter(Boolean);
}

/** Every code-loading variable set in `env`, with the files it loads. */
export function auditPreloadEnv(env: Record<string, unknown>): PreloadFinding[] {
  const out: PreloadFinding[] = [];
  for (const name of OPTION_VARS) {
    const v = env[name];
    if (typeof v !== "string") continue;
    const loads = loadedByOptions(v);
    if (loads.length > 0) out.push({ variable: name, loads });
  }
  for (const { name, split } of LIBRARY_VARS) {
    const v = env[name];
    if (typeof v !== "string") continue;
    const loads = v.split(split).filter(Boolean);
    if (loads.length > 0) out.push({ variable: name, loads });
  }
  return out;
}

type ClaudeEnvSource = {
  where: string;
  env: Record<string, unknown> | null;
  file?: string;
  lines?: ReadonlyMap<string, number>;
};

/** Read the environment and effective property positions from the same settings bytes. */
function settingsEnv(path: string, file: string): ClaudeEnvSource {
  const base = { where: file, file, env: null };
  try {
    const text = readFileSync(path, "utf8");
    const env = (JSON.parse(text) as { env?: unknown })?.env;
    if (!env || typeof env !== "object" || Array.isArray(env)) return base;
    return {
      ...base,
      env: env as Record<string, unknown>,
      lines: locateJsonPropertyLines(text, ["env"])?.get("env"),
    };
  } catch {
    return base;
  }
}

function sameDir(a: string, b: string): boolean {
  try {
    return realpathSync(a) === realpathSync(b);
  } catch {
    return false;
  }
}

/**
 * The environments an agent started from `root` sees: the process environment and the `env`
 * block of each Claude Code settings file. The user file is `$CLAUDE_CONFIG_DIR/settings.json`
 * when that variable is set (Claude Code moves its folder there), else `~/.claude/settings.json`.
 * When the user folder is the project's `.claude`, the user file is the project file, and it is
 * listed once.
 */
export function claudeEnvSources(
  root: string,
  home: string,
  env: Record<string, unknown>,
): ClaudeEnvSource[] {
  const user = claudeConfigHome(home, env);
  const userDir = user.dir;
  const userWhere = `${user.shown}/settings.json`;
  return [
    { where: "process environment", env },
    settingsEnv(join(root, ".claude", "settings.json"), ".claude/settings.json"),
    settingsEnv(join(root, ".claude", "settings.local.json"), ".claude/settings.local.json"),
    sameDir(join(root, ".claude"), userDir)
      ? { where: userWhere, env: null }
      : settingsEnv(join(userDir, "settings.json"), userWhere),
  ];
}

/** Attach the setting's position or the names of the rule and observed variable. */
export function agentEnvFindingEvidence(
  source: ClaudeEnvSource,
  variable: string,
  pattern: string,
  severity: FindingSeverity,
): Pick<
  SecurityCheckResult,
  "hasFindings" | "expectedLocatedFindingCount" | "expectedReportedFindingCount" | "findingSources"
> {
  const position = reportedPositionOrLabels(source.file, source.lines?.get(variable), pattern);
  const evidence =
    position.status === "located"
      ? position
      : collectSourceEvidence([position, reportedFindingLabels(undefined, variable)]);
  return {
    hasFindings: true,
    ...(evidence.status === "located"
      ? { expectedLocatedFindingCount: 1 }
      : { expectedReportedFindingCount: 1 }),
    findingSources: [{ severity, evidence }],
  };
}

/** One warn row per code-loading variable, from the process environment and Claude settings. */
export function runAgentPreload(
  root: string,
  home: string,
  env: Record<string, unknown>,
): SecurityCheckResult[] {
  const sources = claudeEnvSources(root, home, env);
  const rows: SecurityCheckResult[] = [];
  for (const s of sources) {
    if (!s.env) continue;
    for (const f of auditPreloadEnv(s.env)) {
      rows.push({
        category: "exposure",
        name: `${f.variable} loads code (${s.where})`,
        status: "warn",
        severity: "medium",
        ...agentEnvFindingEvidence(s, f.variable, "agent-preload", "medium"),
        detail: `every process that reads ${f.variable} runs this first: ${f.loads.join(", ")}`,
        suggestion:
          "confirm you set this and that the file is yours; kit cannot tell a chosen preload from a planted one",
      });
    }
  }
  return rows;
}
