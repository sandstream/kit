/**
 * Files an agent or editor executes or obeys, recognised by path.
 *
 * A pull that adds a `SessionStart` hook, an MCP server, a folder-open editor task or an
 * `AGENTS.md` line telling the agent to run a script first is how a worm with stolen Git
 * credentials spreads from one machine to the next (kit-research `strutil-core-gem-worm-vs-kit`).
 * `kit security verify-pull` printed "No security concerns" for exactly that pull. The paths are
 * the ones the agent audit and the instruction scan already read, plus every file kit's own agent
 * config writes a gate into; this module only names them for a pulled range. The two lists drifted
 * once (Codex, Cursor and Droid hook files passed a pull unnamed), so `pull-agent-files.test.ts`
 * reads both lists out of their sources and fails on a path missing here. Paths are git paths,
 * always `/`-separated. Pure.
 */
import { INSTRUCTION_NAMES } from "./instruction-scan-files.js";
import { harnessPaths, projectRel, type HarnessSurface } from "./utils/harness-paths.js";

/** Exact paths and what running them means. */
const EXACT: Record<string, string> = {
  ".claude/settings.json": "agent settings (hooks, status line)",
  ".claude/settings.local.json": "agent settings (hooks, status line)",
  ".gemini/settings.json": "agent settings (hooks, MCP servers)",
  ".claude.json": "MCP servers",
  ".mcp.json": "MCP servers",
  ".cursor/mcp.json": "MCP servers",
  ".vscode/mcp.json": "MCP servers",
  "opencode.json": "agent config (MCP servers)",
  "opencode.jsonc": "agent config (MCP servers)",
  ".codex/config.toml": "agent config (hooks, MCP servers)",
  ".codex/config.json": "agent config (MCP servers)",
  ".codex/hooks.json": "agent hooks",
  ".cursor/hooks.json": "agent hooks",
  ".factory/hooks.json": "agent hooks",
  ".factory/hooks/hooks.json": "agent hooks",
  ".agents/hooks.json": "agent hooks",
  ".augment/settings.json": "agent settings (hooks)",
  ".clinerules": "agent rules",
  ".vscode/tasks.json": "editor tasks (can run when the folder opens)",
  ".devcontainer.json": "dev container (runs commands on create)",
  ".devcontainer/devcontainer.json": "dev container (runs commands on create)",
  ".envrc": "direnv (runs on cd)",
  "t3.json": "T3 Code project scripts (run on worktree create and settle)",
  // Aider runs lint-cmd and test-cmd after its own edits; the AI Hulud loader names this file.
  ".aider.conf.yml": "Aider config (lint-cmd, test-cmd run commands)",
};

const FOLDER_KIND: Partial<Record<HarnessSurface, string>> = {
  skills: "agent skill",
  rules: "agent rules",
  commands: "agent command",
  agents: "subagent",
  plugins: "agent plugin",
};

/** Directory prefixes and what their files are. */
const PREFIXES: [string, string][] = [
  [".claude/commands/", "agent command"],
  [".claude/agents/", "subagent"],
  [".claude/rules/", "agent rules"],
  [".claude/skills/", "agent skill"],
  [".claude/hooks/", "agent hook script"],
  [".claude/plugins/", "agent plugin"],
  [".codex/skills/", "agent skill"],
  [".opencode/plugin/", "agent plugin"],
  [".amazonq/cli-agents/", "agent config (hooks)"],
  [".clinerules/hooks/", "agent hook script"],
  [".clinerules/", "agent rules"],
  [".agents/", "agent skill"],
  [".cursor/rules/", "agent rules"],
  [".github/workflows/", "CI workflow"],
  [".husky/", "git hook"],
  [".githooks/", "git hook"],
  // Every other folder of the harness table (src/utils/harness-paths.ts): other harnesses' skills
  // and rule folders, so a folder kit reads is never missing from a pulled range.
  ...harnessPaths({ base: "project", shape: "dir" }).map((h): [string, string] => [
    `${projectRel(h)}/`,
    FOLDER_KIND[h.surface] ?? "agent file",
  ]),
];

/** What an agent or editor does with this path, or null when it is not such a file. */
export function agentFileKind(path: string): string | null {
  if (EXACT[path]) return EXACT[path];
  const base = path.slice(path.lastIndexOf("/") + 1);
  // The instruction scan's names, so a file it reads is never missing from a pulled range.
  if (INSTRUCTION_NAMES.has(base)) return "agent instructions";
  for (const [prefix, kind] of PREFIXES) if (path.startsWith(prefix)) return kind;
  return null;
}

/** The changed paths an agent or editor executes or obeys, with what each one is. */
export function agentFilesIn(paths: string[]): { file: string; kind: string }[] {
  return paths.flatMap((file) => {
    const kind = agentFileKind(file);
    return kind ? [{ file, kind }] : [];
  });
}

/** The terminal colours the lines use; passed in so this module stays free of output state. */
interface Palette {
  yellow: string;
  dim: string;
  reset: string;
}

/** `verify-pull`'s section for these files: none when there are none, at most 20 named. */
export function pulledAgentFileLines(
  files: { file: string; kind: string }[],
  c: Palette,
): string[] {
  if (files.length === 0) return [];
  const lines = [
    `${c.yellow}⚠ ${files.length} file(s) an agent or editor runs or obeys:${c.reset}`,
  ];
  for (const { file, kind } of files.slice(0, 20))
    lines.push(`  ${c.yellow}•${c.reset} ${file}  ${c.dim}${kind}${c.reset}`);
  if (files.length > 20) lines.push(`  ${c.dim}… ${files.length - 20} more${c.reset}`);
  lines.push(
    `${c.dim}  → read them before opening an agent session or the folder in an editor: a hook, MCP server or task here runs on its own.${c.reset}\n`,
  );
  return lines;
}
