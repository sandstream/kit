/**
 * The `agent hooks disabled` row of `kit check`: a settings file turns off every hook of an agent,
 * so kit's gates are wired but never run.
 *
 * kit-research `upstream-watch-2026-12-21` (item 3): with `"disableAllHooks": true` in
 * `~/.claude/settings.json`, Claude Code 2.1.353 ran none of the project's hooks, and `kit check`
 * (74 rows) had no row that said so; `enforcement gate liveness` reads which hooks are wired, not
 * whether the harness runs them.
 *
 * Sources (read 2026-12-21):
 *   - Claude Code, code.claude.com/docs/en/settings-reference: `disableAllHooks` "Turn off hooks, a
 *     custom status line, and a custom `@` file suggestion command at once", scope "Any file".
 *     code.claude.com/docs/en/settings: a single value comes from the highest level that sets it:
 *     managed > `--settings` > `.claude/settings.local.json` > `.claude/settings.json` > user
 *     (`~/.claude/settings.json`, or `$CLAUDE_CONFIG_DIR/settings.json`).
 *   - Gemini CLI, geminicli.com/docs/reference/configuration: `hooksConfig.enabled` "Canonical
 *     toggle for the hooks system. When disabled, no hooks will be executed." Default `true`.
 *     Precedence, lowest first: system defaults, user `~/.gemini/settings.json`, workspace
 *     `.gemini/settings.json`, system settings (`geminiSystemFiles`). The Gemini half applies only
 *     where a Gemini settings file wires kit's gate (`kit agent-config` writes it to the workspace
 *     file): without it, kit has no gate there to lose.
 *
 * Not read: `--settings` on a Claude command line (one session only; `nested-agent-bypass.ts` holds
 * it for a nested `claude` an agent starts), Claude server-managed and MDM settings, and Gemini's
 * per-hook `hooksConfig.disabled` list. Other harnesses with a hooks-off switch are not covered.
 * A file that does not parse sets nothing here. Read-only; never runs anything a file names.
 */
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { claudeManagedDir, geminiSystemFiles } from "./agent-rule-sources.js";
import { claudeConfigHome } from "./claude-config-home.js";
import { claudeMcpTrustRow } from "./claude-mcp-trust.js";
import { claudeSandboxNetworkRow } from "./claude-sandbox-network.js";
import { antigravityGateLiveness } from "./gate-liveness-antigravity.js";
import { antigravitySkillVisibility } from "./gate-antigravity-skills.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "agent hooks disabled";
type Table = Record<string, unknown>;
interface Layer {
  file: string;
  value: Table;
}

/** Where to look; each field defaults to this process (tests inject them). */
export interface HooksDisabledOpts {
  home?: string;
  env?: Record<string, unknown>;
  platform?: NodeJS.Platform;
  /** Claude Code managed settings directories; the OS default when absent. */
  managedDirs?: string[];
  /** Gemini CLI `[system-defaults.json, settings.json]`; the OS default when absent. */
  geminiSystem?: [string, string];
}

function asTable(v: unknown): Table {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Table) : {};
}

function readLayer(abs: string, file: string): Layer | null {
  try {
    return { file, value: asTable(JSON.parse(readFileSync(abs, "utf-8"))) };
  } catch {
    return null;
  }
}

function managedFiles(dir: string): string[] {
  let extra: string[] = [];
  try {
    extra = readdirSync(join(dir, "managed-settings.d"))
      .filter((n) => n.endsWith(".json") && !n.startsWith("."))
      .sort()
      .map((n) => join(dir, "managed-settings.d", n));
  } catch {
    /* no drop-in directory */
  }
  return [join(dir, "managed-settings.json"), ...extra];
}

function present(layers: (Layer | null)[]): Layer[] {
  return layers.filter((l): l is Layer => l !== null);
}

/** Claude Code's settings files, lowest precedence first. */
function claudeLayers(root: string, opts: ClaudeOpts) {
  const home = claudeConfigHome(opts.home, opts.env);
  const out = [
    readLayer(join(home.dir, "settings.json"), `${home.shown}/settings.json`),
    readLayer(join(root, ".claude", "settings.json"), ".claude/settings.json"),
    readLayer(join(root, ".claude", "settings.local.json"), ".claude/settings.local.json"),
  ];
  for (const dir of opts.managedDirs) for (const f of managedFiles(dir)) out.push(readLayer(f, f));
  return present(out);
}

/** Gemini CLI's settings files, lowest precedence first. */
function geminiLayers(root: string, home: string, system: [string, string]): Layer[] {
  return present([
    readLayer(system[0], system[0]),
    readLayer(join(home, ".gemini", "settings.json"), "~/.gemini/settings.json"),
    readLayer(join(root, ".gemini", "settings.json"), ".gemini/settings.json"),
    readLayer(system[1], system[1]),
  ]);
}

/** The value of the highest-precedence layer that sets `get` to a boolean, with its file. */
function winner(layers: Layer[], get: (l: Layer) => unknown): { file: string; on: boolean } | null {
  let out: { file: string; on: boolean } | null = null;
  for (const l of layers) {
    const v = get(l);
    if (typeof v === "boolean") out = { file: l.file, on: v };
  }
  return out;
}

/** True when a Gemini settings file holds a hook whose command runs kit's `gate-bash`. */
function geminiGateWired(layers: Layer[]): boolean {
  return layers.some((l) =>
    Object.values(asTable(l.value.hooks)).some(
      (groups) =>
        Array.isArray(groups) &&
        groups.some((g) => {
          const hooks = asTable(g).hooks;
          return (
            Array.isArray(hooks) &&
            hooks.some((h) => /\bgate-bash\b/.test(String(asTable(h).command ?? "")))
          );
        }),
    ),
  );
}

interface Finding {
  hit: string;
  shadowed: string[];
}

function claudeFinding(layers: Layer[]): Finding | null {
  const get = (l: Layer) => l.value.disableAllHooks;
  const win = winner(layers, get);
  const trues = layers.filter((l) => get(l) === true).map((l) => l.file);
  if (win?.on) {
    return {
      hit: `Claude Code: "disableAllHooks": true in ${trues.join(", ")} turns off every hook, kit's gates included`,
      shadowed: [],
    };
  }
  return trues.length > 0 ? { hit: "", shadowed: trues.map((f) => `${f} (Claude Code)`) } : null;
}

function geminiFinding(layers: Layer[]): Finding | null {
  if (!geminiGateWired(layers)) return null;
  const get = (l: Layer) => asTable(l.value.hooksConfig).enabled;
  const win = winner(layers, get);
  const offs = layers.filter((l) => get(l) === false).map((l) => l.file);
  if (win && !win.on) {
    return {
      hit: `Gemini CLI: "hooksConfig": { "enabled": false } in ${win.file} runs no hook, kit's gate included`,
      shadowed: [],
    };
  }
  return offs.length > 0 ? { hit: "", shadowed: offs.map((f) => `${f} (Gemini CLI)`) } : null;
}

const SUGGESTION =
  'A person decides: remove "disableAllHooks" (Claude Code) or "hooksConfig.enabled": false (Gemini CLI) from the file named, then start a new agent session. kit does not edit it.';

type ClaudeOpts = Required<Omit<HooksDisabledOpts, "geminiSystem">>;

/** `o` with this process's home, environment and managed settings where it names none. */
function claudeOpts(o: HooksDisabledOpts): ClaudeOpts {
  const platform = o.platform ?? process.platform;
  const env = o.env ?? process.env;
  const managedDirs = o.managedDirs ?? [claudeManagedDir(platform, env)];
  return { home: o.home ?? homedir(), env, platform, managedDirs };
}

/** Whether Claude Code trusts every server a project names (`claude-mcp-trust.ts`). */
export function checkClaudeMcpTrust(root: string, o: HooksDisabledOpts = {}): SecurityCheckResult {
  const layers = claudeLayers(root, claudeOpts(o));
  return claudeMcpTrustRow(winner(layers, (l) => l.value.enableAllProjectMcpServers));
}

/** The row: `fail` (high) when a harness's effective setting turns every hook off. */
export function checkHooksDisabled(root: string, o: HooksDisabledOpts = {}): SecurityCheckResult {
  const opts = claudeOpts(o);
  const system = o.geminiSystem ?? (geminiSystemFiles(opts.platform) as [string, string]);
  const found = [
    claudeFinding(claudeLayers(root, opts)),
    geminiFinding(geminiLayers(root, opts.home, system)),
  ].filter((f): f is Finding => f !== null);
  const hits = found.map((f) => f.hit).filter(Boolean);
  const shadowed = found.flatMap((f) => f.shadowed);
  const base = { category: "exposure" as const, name: NAME };
  if (hits.length > 0) {
    return {
      ...base,
      status: "fail",
      severity: "high",
      detail: `${hits.join("; ")}. The agent runs ungated.`,
      suggestion: SUGGESTION,
    };
  }
  const note =
    shadowed.length > 0
      ? `; a hooks-off value in ${shadowed.join(", ")} is overridden by a higher-precedence file`
      : "";
  return { ...base, status: "pass", detail: `no settings file turns agent hooks off${note}` };
}

/** The host rows read from agent settings files, in `kit check` order. */
export function agentSettingsRows(root: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [
    claudeSandboxNetworkRow(root),
    checkHooksDisabled(root),
    checkClaudeMcpTrust(root),
  ];
  const agy = antigravityGateLiveness(root);
  if (agy) rows.push(agy);
  const agySkills = antigravitySkillVisibility(root);
  if (agySkills) rows.push(agySkills);
  return rows;
}
