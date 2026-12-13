/**
 * The repository files that pulled agent and editor files run.
 *
 * `kit security verify-pull` named the five files the AI Hulud worm planted (two `SessionStart`
 * hooks, an always-apply Cursor rule, a folder-open VS Code task and a CI step) and not
 * `.github/setup.js`, the 7 MB loader every one of them runs, added in the same pull (kit-research
 * `ai-hulud-agent-config-worm-vs-kit`, plan item 4). This reads each pulled agent file for what it
 * launches and names the repository file behind each launch:
 *
 * - hooks (`hookCommands`, the reader `kit agent-audit` uses) and MCP servers (`mcpServers`,
 *   `servers`, `mcp`, Codex `mcp_servers`), in JSON, JSONC and Codex TOML;
 * - VS Code tasks with `runOn: folderOpen` (src/vscode-tasks.ts);
 * - code spans that start with an interpreter (`node`, `python`, `sh`, …) in instruction files
 *   every session loads, Cursor rules with `alwaysApply: true` and Windsurf rules with
 *   `trigger: always_on`;
 * - Aider's `lint-cmd` and `test-cmd`, which it runs after its own edits.
 *
 * Paths resolve like hook scripts (`scriptPaths`, src/agent-hook-scripts.ts) and count only when the
 * pulled tree holds them. One file run from two or more launchers is said out loud: the worm ran
 * one loader from four. Pure; the caller reads the blobs.
 */
import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import { hookCommands, scriptPaths } from "./agent-hook-scripts.js";
import { folderOpenTasks, stripJsonc, workspaceRelative } from "./vscode-tasks.js";

/** One thing a pulled file starts: the file, how it starts it, and the command. */
export interface Launch {
  from: string;
  how: string;
  command: string;
}

/** A repository file pulled agent files run, with what runs it. */
export interface PulledRun {
  file: string;
  launchers: { from: string; how: string }[];
}

const INTERPRETER =
  /^(?:node|nodejs|bun|deno|tsx|ts-node|python3?|py|sh|bash|zsh|ruby|perl|php|pwsh|powershell)(?:\.exe)?\s/i;
const PROJECT_DIR = /\$\{?[A-Z_]*PROJECT_DIR\}?[\\/]/g;

/** A JSON, JSONC or TOML text as an object, or null. Codex keeps MCP servers in `mcp_servers`. */
function parseConfig(file: string, text: string): Record<string, unknown> | null {
  try {
    const obj: unknown = file.endsWith(".toml") ? parseToml(text) : JSON.parse(stripJsonc(text));
    return obj && typeof obj === "object" && !Array.isArray(obj)
      ? (obj as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** `command` and `args` of one MCP server entry; OpenCode gives `command` as an array. */
function serverCommand(server: unknown): string | null {
  const s = server as { command?: unknown; args?: unknown } | null;
  const parts = [s?.command, s?.args].flat().filter((p): p is string => typeof p === "string");
  return parts.length > 0 ? parts.join(" ") : null;
}

function mcpLaunches(from: string, obj: Record<string, unknown>): Launch[] {
  const out: Launch[] = [];
  for (const key of ["mcpServers", "servers", "mcp", "mcp_servers"]) {
    const map = obj[key];
    if (!map || typeof map !== "object" || Array.isArray(map)) continue;
    for (const [name, server] of Object.entries(map)) {
      const command = serverCommand(server);
      if (command) out.push({ from, how: `MCP server "${name}"`, command });
    }
  }
  return out;
}

function configLaunches(from: string, text: string): Launch[] {
  const obj = parseConfig(from, text);
  if (!obj) return [];
  const json = JSON.stringify(obj);
  const hooks = hookCommands(json).map(([event, command]) => ({
    from,
    how: `${event} hook`,
    command,
  }));
  const tasks = from.endsWith(".vscode/tasks.json")
    ? folderOpenTasks(json).flatMap((t) =>
        t.commands.map((command) => ({ from, how: `folderOpen task "${t.label}"`, command })),
      )
    : [];
  return [...hooks, ...mcpLaunches(from, obj), ...tasks];
}

/** The front matter of a rule file, or "" when it has none. */
function frontMatter(text: string): string {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  return m ? m[1] : "";
}

/** How an always-loaded rule or instruction file is loaded, or null when it is not always loaded. */
function alwaysLoaded(file: string, kind: string, text: string): string | null {
  if (kind === "agent instructions") return "instructions (always loaded)";
  const fm = frontMatter(text);
  if (file.endsWith(".mdc") && /^alwaysApply:\s*true\s*$/m.test(fm)) return "always-apply rule";
  if (file.startsWith(".windsurf/") && /^trigger:\s*always_on\s*$/m.test(fm))
    return "always-on rule";
  return null;
}

/** Code spans that start with an interpreter, in a file the agent always reads. */
function instructionLaunches(from: string, how: string, text: string): Launch[] {
  const out: Launch[] = [];
  for (const m of text.matchAll(/`([^`\n]+)`/g)) {
    const command = m[1].trim();
    if (INTERPRETER.test(command)) out.push({ from, how, command });
  }
  return out;
}

/** Aider's `lint-cmd` and `test-cmd` scalar lines. A YAML list form is not read. */
function aiderLaunches(from: string, text: string): Launch[] {
  const out: Launch[] = [];
  for (const m of text.matchAll(/^(lint-cmd|test-cmd)\s*:\s*(.+)$/gm)) {
    const command = m[2].trim().replace(/^["']|["']$/g, "");
    if (command) out.push({ from, how: `Aider ${m[1]}`, command });
  }
  return out;
}

/** What one pulled agent file launches, read from its content. */
export function launchesIn(file: string, kind: string, text: string): Launch[] {
  if (/\.(json|jsonc|toml)$/.test(file)) return configLaunches(file, text);
  if (posix.basename(file) === ".aider.conf.yml") return aiderLaunches(file, text);
  const how = alwaysLoaded(file, kind, text);
  return how ? instructionLaunches(file, how, text) : [];
}

/** The repository paths a command runs that `inTree` holds, `/`-separated and normalized. */
export function launchTargets(command: string, inTree: (path: string) => boolean): string[] {
  const plain = workspaceRelative(command).replace(PROJECT_DIR, "");
  const out: string[] = [];
  for (const raw of scriptPaths(plain)) {
    const path = posix.normalize(raw.replace(/\\/g, "/"));
    if (path.startsWith("../") || posix.isAbsolute(path) || out.includes(path)) continue;
    if (inTree(path)) out.push(path);
  }
  return out;
}

/** The repository files the launches run, each with its launchers, in first-seen order. */
export function runTargets(launches: Launch[], inTree: (path: string) => boolean): PulledRun[] {
  const byFile = new Map<string, PulledRun>();
  for (const l of launches) {
    for (const file of launchTargets(l.command, inTree)) {
      const run = byFile.get(file) ?? { file, launchers: [] };
      if (!run.launchers.some((x) => x.from === l.from && x.how === l.how))
        run.launchers.push({ from: l.from, how: l.how });
      byFile.set(file, run);
    }
  }
  return [...byFile.values()];
}

/** The terminal colours the lines use; passed in so this module stays free of output state. */
interface Palette {
  yellow: string;
  dim: string;
  reset: string;
}

function sizeText(bytes: number | null): string {
  if (bytes === null) return "size unknown";
  return bytes >= 1_000_000 ? `${(bytes / 1_000_000).toFixed(1)} MB` : `${bytes} bytes`;
}

/** `verify-pull`'s section for the files pulled agent files run; none when there are none. */
export function pulledRunLines(
  runs: (PulledRun & { bytes: number | null; changed: boolean })[],
  c: Palette,
): string[] {
  if (runs.length === 0) return [];
  const lines = [`${c.yellow}⚠ ${runs.length} repository file(s) those files run:${c.reset}`];
  for (const run of runs.slice(0, 20)) {
    const when = run.changed ? "added or changed in this pull" : "not changed in this pull";
    lines.push(
      `  ${c.yellow}•${c.reset} ${run.file}  ${c.dim}${sizeText(run.bytes)}, ${when}${c.reset}`,
    );
    for (const l of run.launchers) lines.push(`      ${c.dim}${l.from}  ${l.how}${c.reset}`);
  }
  if (runs.length > 20) lines.push(`  ${c.dim}… ${runs.length - 20} more${c.reset}`);
  for (const run of runs) {
    const from = new Set(run.launchers.map((l) => l.from));
    if (from.size < 2) continue;
    lines.push(
      `${c.yellow}⚠ ${run.file} is run from ${from.size} agent or editor files.${c.reset} ${c.dim}One script behind several launchers is the AI Hulud worm's shape; read it before opening an agent session or the folder.${c.reset}`,
    );
  }
  lines.push("");
  return lines;
}
