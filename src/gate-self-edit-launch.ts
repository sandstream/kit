/**
 * `gate-self-edit` for the other code a harness runs outside every gate: MCP servers and hook
 * scripts (kit-research `open-items-2026-11-25` #1 and `agent-config-audit`; Wave 1 item 1.1 of
 * `decision-sweep-2026-12-04`). A stdio MCP server is a command the harness starts itself, like a
 * hook, so an agent that may add one can run anything without a gate seeing it. kit#985 closed that
 * for hook entries in the settings files; this closes it for servers and for the scripts hooks run.
 *
 * - **MCP servers.** A Write, Edit or MultiEdit is refused when the resulting file holds a server
 *   the current one does not, or holds one whose entry changed, in `<repo>/.mcp.json`, the
 *   `mcpServers` of `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude/settings.json`
 *   or `~/.claude.json` (top level and each `projects.<path>`), or the `[mcp_servers]` of
 *   `<repo>/.codex/config.toml` and `$CODEX_HOME/config.toml` (default `~/.codex`). Removing a server
 *   and editing any other key pass. A result that cannot be computed is refused for `.mcp.json`, and
 *   for the others when the tool input mentions MCP. A result that does not parse loads no server, so
 *   it passes here (the hook and deny-rule checks still apply to it).
 * - **Hook scripts.** A write to any file under `.claude/hooks/` (project or `~/.claude`) is refused,
 *   and so is a write to a file a hook command names (a word with a path separator or a script
 *   extension, with `~`, `$HOME` and `$CLAUDE_PROJECT_DIR` expanded) in any Claude Code settings file
 *   or Codex hook file.
 * - **Shell.** A command segment that changes `.mcp.json`, `~/.claude.json`, a `.claude/hooks/` file
 *   or a referenced hook script (by redirect or a command such as `sed`, `tee`, `cp`) is refused, and
 *   so is one that changes a settings file or Codex `config.toml` in a command that mentions
 *   `mcpServers` or `mcp_servers`. Not seen: a file reached through `cd` alone, a write by an
 *   interpreter (`python -c`, `node -e`), and a copy of a prepared file onto a settings file or
 *   `config.toml` that holds no kit gate (one that holds it is refused by the rules in
 *   `gate-self-edit.ts` whatever the command does).
 *
 * A person is not gated: they add a server with the harness's own command (`claude mcp add`,
 * `codex mcp add`) or by editing the file, exactly as a person adds a hook since kit#985.
 * Pure functions over a `read` callback; the caller computes the resulting text.
 */
import { isAbsolute, join, relative, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";

import { codexHookTargets } from "./gate-self-edit-codex.js";

export interface LaunchWriteContext {
  cwd: string;
  home: string;
  codexHome: string | undefined;
  read: (path: string) => string | null;
}

type McpKind = "mcp-json" | "claude-settings" | "claude-user" | "codex-config";

const MCP_PERSON =
  "the harness starts an MCP server outside kit's gates, so a person adds it, not the agent (the harness's own command run by a person, such as `claude mcp add` or `codex mcp add`; `kit mcp` lists the servers .kit.toml declares)";

const HOOK_PERSON =
  "the harness runs a hook script outside kit's gates, so a person writes it, not the agent";

function fold(path: string): string {
  return process.platform === "win32" || process.platform === "darwin" ? path.toLowerCase() : path;
}

function samePath(a: string, b: string): boolean {
  return fold(a) === fold(b);
}

function inside(dir: string, abs: string): boolean {
  const rel = relative(fold(dir), fold(abs));
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

function claudeSettings(at: LaunchWriteContext): string[] {
  return [
    resolve(at.cwd, ".claude", "settings.json"),
    resolve(at.cwd, ".claude", "settings.local.json"),
    join(at.home, ".claude", "settings.json"),
  ];
}

function codexConfigs(at: LaunchWriteContext): string[] {
  return codexHookTargets(at.cwd, at.home, at.codexHome).filter((p) => /\.toml$/i.test(p));
}

/** Which MCP config `abs` is, with the name the message uses; null when it is none. */
function mcpKindOf(abs: string, at: LaunchWriteContext): { kind: McpKind; name: string } | null {
  if (samePath(abs, resolve(at.cwd, ".mcp.json"))) return { kind: "mcp-json", name: ".mcp.json" };
  if (samePath(abs, join(at.home, ".claude.json"))) {
    return { kind: "claude-user", name: "~/.claude.json" };
  }
  if (claudeSettings(at).some((p) => samePath(p, abs))) {
    return { kind: "claude-settings", name: relative(at.cwd, abs) || abs };
  }
  if (codexConfigs(at).some((p) => samePath(p, abs))) {
    return { kind: "codex-config", name: "config.toml [mcp_servers]" };
  }
  return null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function addServers(out: Map<string, string>, servers: unknown, prefix: string): void {
  if (!isRecord(servers)) return;
  for (const [name, entry] of Object.entries(servers)) {
    out.set(`${prefix}${name}`, JSON.stringify(entry));
  }
}

/** Each server of an MCP config text, name to its entry as JSON; null when the text does not parse. */
function serversOf(kind: McpKind, text: string): Map<string, string> | null {
  let cfg: unknown;
  try {
    cfg = kind === "codex-config" ? parseToml(text) : JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(cfg)) return null;
  const out = new Map<string, string>();
  addServers(out, kind === "codex-config" ? cfg.mcp_servers : cfg.mcpServers, "");
  if (kind === "claude-user" && isRecord(cfg.projects)) {
    for (const [path, project] of Object.entries(cfg.projects)) {
      if (isRecord(project)) addServers(out, project.mcpServers, `${path}: `);
    }
  }
  return out;
}

/** The text a tool input writes: `content`, `new_string`, and each `edits[].new_string`. */
function inputText(input: Record<string, unknown>): string {
  const parts = [input.content, input.new_string];
  if (Array.isArray(input.edits)) {
    for (const e of input.edits) parts.push((e as { new_string?: unknown } | null)?.new_string);
  }
  return parts.filter((p): p is string => typeof p === "string").join("\n");
}

function mcpRefusal(
  target: { kind: McpKind; name: string },
  current: string | null,
  next: string | null,
  input: Record<string, unknown>,
): string | null {
  if (next === null) {
    const mentions = target.kind === "mcp-json" || /mcp/i.test(inputText(input));
    return mentions ? `the edit to ${target.name} cannot be checked for new MCP servers` : null;
  }
  const after = serversOf(target.kind, next);
  if (after === null) return null;
  const before = serversOf(target.kind, current ?? "") ?? new Map<string, string>();
  for (const [name, entry] of after) {
    if (before.get(name) === entry) continue;
    const verb = before.has(name) ? "change" : "add";
    return `the write would ${verb} the MCP server "${name}" in ${target.name}; ${MCP_PERSON}`;
  }
  return null;
}

/** Each hook command string of a parsed Claude Code settings or Codex hook config. */
function hookCommands(cfg: unknown): string[] {
  const hooks = isRecord(cfg) ? cfg.hooks : undefined;
  if (!isRecord(hooks)) return [];
  const out: string[] = [];
  for (const groups of Object.values(hooks)) {
    for (const group of Array.isArray(groups) ? groups : []) {
      const handlers = isRecord(group) ? group.hooks : undefined;
      for (const h of Array.isArray(handlers) ? handlers : []) {
        if (isRecord(h) && typeof h.command === "string") out.push(h.command);
      }
    }
  }
  return out;
}

function parseHookFile(path: string, text: string): unknown {
  try {
    return /\.toml$/i.test(path) ? parseToml(text) : JSON.parse(text);
  } catch {
    return undefined;
  }
}

const SCRIPT_EXT = /\.(?:sh|bash|zsh|js|mjs|cjs|ts|py|rb|pl|ps1|cmd|bat)$/i;

/** The files a hook command names: words with a path separator or a script extension. */
function scriptPaths(command: string, at: LaunchWriteContext): string[] {
  const out: string[] = [];
  for (const raw of command.split(/\s+/)) {
    const word = raw
      .replace(/^["']|["']$/g, "")
      .replace(/^~(?=[\\/]|$)/, at.home)
      .replace(/\$\{?HOME\}?|%USERPROFILE%/g, at.home)
      .replace(/\$\{?CLAUDE_PROJECT_DIR\}?/g, at.cwd);
    if (!word || word.startsWith("-") || /[$=%]/.test(word)) continue;
    if (/[\\/]/.test(word) || SCRIPT_EXT.test(word)) out.push(resolve(at.cwd, word));
  }
  return out;
}

/** Every file a hook command names, in the Claude Code settings files and Codex hook files. */
function referencedHookScripts(at: LaunchWriteContext): string[] {
  const files = [...claudeSettings(at), ...codexHookTargets(at.cwd, at.home, at.codexHome)];
  return files.flatMap((file) => {
    const text = at.read(file);
    if (text === null) return [];
    return hookCommands(parseHookFile(file, text)).flatMap((cmd) => scriptPaths(cmd, at));
  });
}

/** The MCP configs and hook scripts guarded here that no other part of the gate lists. */
export function launchFiles(at: LaunchWriteContext): string[] {
  return [
    resolve(at.cwd, ".mcp.json"),
    join(at.home, ".claude.json"),
    ...referencedHookScripts(at),
  ];
}

function agentOrSkillDirs(at: LaunchWriteContext): Array<{ dir: string; label: string }> {
  const dirs: Array<{ dir: string; label: string }> = [
    { dir: resolve(at.cwd, ".claude", "agents"), label: ".claude/agents" },
    { dir: resolve(at.cwd, ".codex", "agents"), label: ".codex/agents" },
    { dir: resolve(at.cwd, ".claude", "skills"), label: ".claude/skills" },
    { dir: resolve(at.cwd, ".agents", "skills"), label: ".agents/skills" },
    { dir: resolve(at.cwd, ".codex", "skills"), label: ".codex/skills" },
    { dir: join(at.home, ".claude", "agents"), label: "~/.claude/agents" },
    { dir: join(at.home, ".claude", "skills"), label: "~/.claude/skills" },
    { dir: join(at.home, ".agents", "skills"), label: "~/.agents/skills" },
    { dir: join(at.home, ".codex", "agents"), label: "~/.codex/agents" },
    { dir: join(at.home, ".codex", "skills"), label: "~/.codex/skills" },
  ];
  if (at.codexHome) {
    dirs.push(
      { dir: join(at.codexHome, "agents"), label: "$CODEX_HOME/agents" },
      { dir: join(at.codexHome, "skills"), label: "$CODEX_HOME/skills" },
    );
  }
  return dirs;
}

function hookScriptRefusal(abs: string, at: LaunchWriteContext): string | null {
  const dirs = [resolve(at.cwd, ".claude", "hooks"), join(at.home, ".claude", "hooks")];
  if (dirs.some((dir) => inside(dir, abs))) {
    return `the write would create or change ${relative(at.cwd, abs) || abs} under .claude/hooks; ${HOOK_PERSON}`;
  }
  const hitDir = agentOrSkillDirs(at).find(({ dir }) => inside(dir, abs));
  if (hitDir) {
    return `the write would create or change a subagent or skill (${relative(at.cwd, abs) || abs}) under ${hitDir.label}; a person adds or changes subagents and skills, not the agent`;
  }
  if (referencedHookScripts(at).some((p) => samePath(p, abs))) {
    return `the write would change ${relative(at.cwd, abs) || abs}, which a hook runs; ${HOOK_PERSON}`;
  }
  return null;
}

/**
 * Why a Write, Edit or MultiEdit is refused for an MCP server or a hook script, or null.
 * `compute` gives the file after the tool call from its current text, or null.
 */
export function launchWriteRefusal(
  abs: string,
  input: Record<string, unknown>,
  compute: (current: string | null) => string | null,
  at: LaunchWriteContext,
): string | null {
  const hook = hookScriptRefusal(abs, at);
  if (hook) return hook;
  const target = mcpKindOf(abs, at);
  if (!target) return null;
  const current = at.read(abs);
  return mcpRefusal(target, current, compute(current), input);
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const START = String.raw`(?:^|[\s"'=\\/])`;

/**
 * The file names a shell write may not touch: `.mcp.json`, `.claude.json`, `.claude/hooks/`, and
 * the base name of each script a hook names that has an extension (a bare name such as `kit` would
 * match ordinary words; `~/.kit/` is guarded by `trail-guard.ts`). A file reached through `cd` alone
 * is not seen.
 */
function launchFileName(at: LaunchWriteContext): RegExp {
  const names = [String.raw`\.mcp\.json\b`, String.raw`\.claude\.json\b`];
  const bases = new Set(referencedHookScripts(at).map((p) => p.split(/[\\/]/).pop() ?? ""));
  for (const base of bases) if (/\.\w+$/.test(base)) names.push(`${escapeRegExp(base)}(?![\\w.-])`);
  return new RegExp(`${START}(?:${names.join("|")})|\\.claude[\\\\/]hooks[\\\\/]`, "i");
}

/** A subagent or skill folder, as a shell command names it (see `agentOrSkillDirs`). */
const AGENT_OR_SKILL_DIR =
  /\.(?:claude|codex)[\\/](?:agents|skills)[\\/]|\.agents[\\/]skills[\\/]/i;

/** A Claude Code settings file or a Codex `config.toml`, as a shell command names it. */
const MCP_CONFIG_NAME =
  /\.claude[\\/]settings(?:\.local)?\.json|(?:\.codex|\$\{?CODEX_HOME\}?)[\\/]config\.toml\b/i;

/**
 * Why a shell command is refused for an MCP server config, a hook script, or a subagent or skill
 * folder, or null.
 * `writesInto` says whether a segment of the command changes a file whose name matches.
 */
export function launchCommandRefusal(
  command: string,
  at: LaunchWriteContext,
  writesInto: (command: string, name: RegExp) => boolean,
): string | null {
  const mcpTable = /mcpServers|mcp_servers/.test(command) && writesInto(command, MCP_CONFIG_NAME);
  if (mcpTable || writesInto(command, launchFileName(at))) {
    return `the command changes an MCP server config or a hook script, which the harness runs outside kit's gates; a person changes it, not the agent (the harness's own command run by a person, such as \`claude mcp add\` or \`codex mcp add\`)`;
  }
  if (writesInto(command, AGENT_OR_SKILL_DIR)) {
    return "the command changes a subagent or skill folder, which the harness loads outside kit's gates; a person adds or changes subagents and skills, not the agent";
  }
  return null;
}
