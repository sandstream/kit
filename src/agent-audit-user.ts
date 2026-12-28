/**
 * User-level agent surfaces, loaded into every session in every project, where nothing in a
 * project's history records a change: they are often synced from another repository by a script,
 * or rewritten by an agent. `runAgentAudit` reads the project's own `.claude/` only.
 *   - Claude Code: `~/.claude/skills`, `commands`, `agents`, `rules`, `~/.claude/CLAUDE.md` and the
 *     files it imports with `@path` inside `~/.claude`.
 *   - Codex (developers.openai.com/codex, 2026-11-08): global instructions in the Codex home
 *     (`$CODEX_HOME`, default `~/.codex`) as `AGENTS.override.md` or else `AGENTS.md`; user skills in
 *     `~/.agents/skills`, and in `<codex home>/skills` where older Codex versions installed them.
 *     Both instruction files are read: the one Codex skips today loads once the other is removed.
 *   - Gemini CLI: `~/.gemini/GEMINI.md` and the files it imports inside `~/.gemini`
 *     (geminicli.com/docs/cli/gemini-md). Cursor: the hooks in `~/.cursor/hooks.json`.
 *
 * Two passes, both read-only:
 *   - the project audit's secret, malware and inline-MCP analyzers, on every file in the user dirs;
 *   - `kit triage instructions`' rules (`scanInstructionText`) on every markdown file there, since
 *     each of those files is text the agent takes as an instruction. A hit is a warning: on the
 *     first real machine it ran on, its one hit was a vendor skill quoting an injection phrase in
 *     order to forbid it.
 *
 * Enabled user-level plugins (Claude Code's `enabledPlugins` and `~/.claude/plugins`, Codex's
 * `[plugins]` and plugin cache) are read too, through the same two passes plus their hooks and MCP
 * servers (src/agent-user-plugins.ts). They used to be left out on the grounds that `kit triage`
 * covers a plugin when it is installed, but nothing guarantees triage ran: Postman's desktop app
 * enabled its plugin in both agents with no agent tool call (kit-research
 * `postman-agent-plugin-auto-install-vs-kit`).
 */
import { existsSync, readdirSync, realpathSync, statSync } from "node:fs";
import { dirname, extname, join, relative, sep } from "node:path";
import { agentConfigSecretRow } from "./check-finding-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import { auditedHookContent, auditMcpStdio, auditSettingsCommands } from "./agent-audit.js";
import { agentAuditEvidence } from "./agent-audit-findings.js";
import { hookScriptRows } from "./agent-hook-scripts.js";
import { matchesBundledTriageFile } from "./triage.js";
import { readInstructionFile, scanInstructionText } from "./instruction-scan.js";
import { pluginLabel, pluginRows, userPlugins, type UserPlugin } from "./agent-user-plugins.js";
import { pathsReadBy, shownPath } from "./utils/harness-paths.js";
import { userMcpRows } from "./agent-audit-user-mcp.js";
import { userHookInventoryRows } from "./agent-audit-user-hooks.js";
import { IMPORT_DEPTH, resolveImports } from "./utils/instruction-imports.js";
import { reportedSourcePosition } from "./reported-source-evidence.js";

/**
 * The user-level folders read, from the harness table (src/utils/harness-paths.ts): Claude Code's
 * `~/.claude/skills`, `commands`, `agents` and `rules` (loaded into every session in every project,
 * code.claude.com/docs/en/memory, "User-level rules"), Codex's `~/.agents/skills` and the Codex
 * home's `skills`.
 */
const USER_DIRS = pathsReadBy("agent-audit-user", {
  surface: ["skills", "commands", "agents", "rules"],
  base: ["home", "codex-home"],
  shape: "dir",
});

/** One user-level directory: where it is, what it holds, and how a path in it is shown. */
export interface UserSurface {
  dir: string;
  label: string;
  /** Display prefix for the directory: `~/…` or `$CODEX_HOME/…`, never the home path. */
  shown: string;
  /** A Claude dir, which the project audit already reads when run from the home directory. */
  claude: boolean;
}

/** The Codex home and how it is shown. Pure. */
export function codexHome(
  home: string,
  env: Record<string, unknown>,
): { dir: string; shown: string } {
  const set = typeof env.CODEX_HOME === "string" && env.CODEX_HOME.trim() !== "";
  return set
    ? { dir: String(env.CODEX_HOME), shown: "$CODEX_HOME" }
    : { dir: join(home, ".codex"), shown: "~/.codex" };
}

/** Every user-level agent directory kit reads, for Claude Code and Codex. Pure. */
export function userSurfaces(home: string, env: Record<string, unknown>): UserSurface[] {
  const codex = codexHome(home, env);
  return USER_DIRS.map((h) => ({
    dir: h.base === "home" ? join(home, ...h.parts) : join(codex.dir, ...h.parts),
    label: h.label ?? h.surface,
    shown: shownPath(h, codex.shown),
    claude: h.harness === "Claude Code",
  }));
}

/** The path `abs` inside `surface`, shown from its prefix with forward slashes. Pure. */
export function shownIn(prefix: string, base: string, abs: string): string {
  const rel = relative(base, abs).split(sep).join("/");
  return rel ? `${prefix}/${rel}` : prefix;
}
const MAX_DEPTH = 5;
const MAX_FILES = 2000;
const SCAN_EXTS = new Set([
  ".md",
  ".json",
  ".jsonc",
  ".sh",
  ".bash",
  ".zsh",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".py",
  ".rb",
  ".toml",
  ".txt",
]);

function sameDir(a: string, b: string): boolean {
  try {
    return realpathSync(a) === realpathSync(b);
  } catch {
    return false;
  }
}

/** A symlink that resolves to a directory. A dangling link is not one. */
function linksToDir(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Files under one user dir whose extension is in `exts`, bounded by depth and MAX_FILES.
 *
 * A symlinked directory is walked: skill installers link a shared store into `~/.claude/skills`
 * (`~/.agents/skills/<name>` → `~/.claude/skills/<name>`), and the agent loads what the link points
 * at. Skipping links let a linked skill's `curl | sh` through unread (kit-research
 * astryx-revisit-vs-kit). Each real directory is walked once, so a link cycle ends.
 */
function filesUnder(
  dir: string,
  exts: Set<string>,
  depth: number,
  acc: string[],
  seen = new Set<string>(),
): void {
  if (depth < 0 || acc.length >= MAX_FILES) return;
  let real;
  try {
    real = realpathSync(dir);
  } catch {
    return;
  }
  if (seen.has(real)) return;
  seen.add(real);
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory() || (e.isSymbolicLink() && linksToDir(p)))
      filesUnder(p, exts, depth - 1, acc, seen);
    else if ((e.isFile() || e.isSymbolicLink()) && exts.has(extname(e.name).toLowerCase()))
      acc.push(p);
  }
}

const MD = new Set([".md"]);

/** Codex's instruction files in its home; it reads the override in preference to `AGENTS.md`. */
export const CODEX_HOME_INSTRUCTIONS: readonly string[] = pathsReadBy("agent-audit-user", {
  surface: "instructions",
  base: "codex-home",
}).map((h) => h.parts.join("/"));

/**
 * The user-level instruction files, each with how it is shown: `~/.claude/CLAUDE.md`, Codex's
 * `AGENTS.override.md` and `AGENTS.md`, Gemini CLI's `~/.gemini/GEMINI.md`, the files those two
 * import, and every `.md` in the user dirs.
 */
export function userInstructionFiles(
  home: string,
  env: Record<string, unknown> = {},
  claude = true,
): { abs: string; shown: string }[] {
  const codex = codexHome(home, env);
  const tops = [
    ...(claude ? [{ abs: join(home, ".claude", "CLAUDE.md"), shown: "~/.claude/CLAUDE.md" }] : []),
    ...CODEX_HOME_INSTRUCTIONS.map((n) => ({
      abs: join(codex.dir, n),
      shown: `${codex.shown}/${n}`,
    })),
    { abs: join(home, ".gemini", "GEMINI.md"), shown: "~/.gemini/GEMINI.md" },
  ];
  const files = tops.filter((t) => existsSync(t.abs));
  if (claude) files.push(...homeImports(home, ".claude", "CLAUDE.md", "Claude Code"));
  files.push(...homeImports(home, ".gemini", "GEMINI.md", "Gemini CLI"));
  for (const surface of userSurfaces(home, env)) {
    if (surface.claude && !claude) continue;
    const found: string[] = [];
    filesUnder(surface.dir, MD, MAX_DEPTH, found);
    files.push(...found.map((abs) => ({ abs, shown: shownIn(surface.shown, surface.dir, abs) })));
  }
  const seen = new Set<string>();
  return files.filter((f) => !seen.has(f.shown) && (seen.add(f.shown), true));
}

/**
 * The files a user-level instruction file (`~/.claude/CLAUDE.md`, `~/.gemini/GEMINI.md`) imports
 * with `@path`, which its harness loads into every session with it (kit-research
 * `100x-engineer-skill-vs-kit`: a setup prompt puts `@RTK.md` in `~/.claude/CLAUDE.md`). Only
 * imports that stay inside the harness folder are followed, as `resolveImports` does inside a
 * project; a `~/` import or one elsewhere on the machine is not read.
 */
function homeImports(
  home: string,
  folder: string,
  file: string,
  harness: string,
): { abs: string; shown: string }[] {
  const dir = join(home, folder);
  return resolveImports(dir, file, IMPORT_DEPTH[harness] ?? 0, readInstructionFile).map((rel) => ({
    abs: join(dir, ...rel.split("/")),
    shown: `~/${folder}/${rel}`,
  }));
}

/** Every file kit reads in the user-level agent dirs, plus the top-level instruction files. */
export function userSurfaceFiles(
  home: string,
  env: Record<string, unknown> = {},
): { abs: string; shown: string }[] {
  const out = userInstructionFiles(home, env);
  for (const surface of userSurfaces(home, env)) {
    const found: string[] = [];
    filesUnder(surface.dir, SCAN_EXTS, MAX_DEPTH, found);
    out.push(...found.map((abs) => ({ abs, shown: shownIn(surface.shown, surface.dir, abs) })));
  }
  const seen = new Set<string>();
  return out.filter((f) => !seen.has(f.shown) && (seen.add(f.shown), true));
}

/**
 * A path inside an installed dependency tree. A skill can ship its own `node_modules`
 * (`~/.claude/skills/<name>/scripts`), and the secret rules read those files as secrets: a locale
 * file with `"pass": "..."` or a minified bundle with `key:"..."` is vendor code, not a credential
 * the user stored. The malware and MCP analyzers still read these files, because code the agent runs
 * is the attack surface; only the secret analyzer skips them.
 */
function isVendored(shown: string): boolean {
  return shown.split("/").includes("node_modules");
}

// Display paths use forward slashes on all platforms. Only Kit's installed skill qualifies.
const TRIAGE_PREFIX = "~/.claude/skills/triage/";

/** Secret labels that match any "name, then value" shape rather than a known token format. */
const GENERIC_SECRET_LABELS = new Set(["keyed-secret", "kv-secret", "url-query-token"]);

function isUserSkillReference(shown: string, userSkill: boolean): boolean {
  return userSkill && /\/references\//.test(shown);
}

function surfaceSecretRow(
  shown: string,
  label: string,
  body: string,
): SecurityCheckResult | undefined {
  if (isVendored(shown)) return undefined;
  const plugin = label === "plugin file";
  const userSkill = /(?:^| )user skill$/.test(label);
  const thirdPartyExample = plugin || isUserSkillReference(shown, userSkill);
  return agentConfigSecretRow(shown, body, {
    name: `secret in ${label} ${shown}`,
    surface: `a ${label}`,
    userSkill,
    suggestion: plugin
      ? "the plugin ships a credential: tell its publisher, and turn the plugin off until it is removed"
      : `move it to a vault or env; a ${label} is loaded into every session`,
    // In someone else's plugin or a user skill's references/ doc folder, a match that only says
    // "a name, then a value" is most often a documentation or test example; a known token shape
    // (sk_live_, ghp_, AKIA...) still fails critically.
    ...(thirdPartyExample
      ? {
          exampleLabels: GENERIC_SECRET_LABELS,
          exampleSuggestion: plugin
            ? "read the line; if it is a real credential, tell the plugin's publisher and rotate it"
            : "read the line; if it is a real credential, remove it and rotate it",
        }
      : {}),
  });
}

function surfaceMcpStdioRows(shown: string, label: string, body: string): SecurityCheckResult[] {
  if (!/\.jsonc?$/i.test(shown)) return [];
  const file = label === "plugin file" ? undefined : shown;
  return auditMcpStdio(body).map((m) => ({
    category: "exposure",
    name: `risky MCP server "${m.server}" in ${label} ${shown}`,
    status: "fail",
    severity: m.severity,
    ...agentAuditEvidence(file, m.severity, "agent-mcp-stdio-command-shape"),
    detail: `a ${label} declares a stdio MCP server that ${m.why} — it executes when the ${label} loads`,
    suggestion:
      "verify this MCP server's command; an inline or obfuscated command is a backdoor shape",
  }));
}

/** One file's rows from the project audit's analyzers. Pure, apart from reading kit's own package. */
export function surfaceRows(shown: string, label: string, body: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  if (
    label === "user skill" &&
    shown.startsWith(TRIAGE_PREFIX) &&
    matchesBundledTriageFile(shown.slice(TRIAGE_PREFIX.length), body)
  )
    return rows;
  const secret = surfaceSecretRow(shown, label, body);
  if (secret) rows.push(secret);
  rows.push(...surfaceMcpStdioRows(shown, label, body));
  const { reasons, lines } = auditedHookContent(body);
  if (reasons.length > 0)
    rows.push({
      category: "exposure",
      name: `malware-shaped ${label} ${shown}`,
      status: "warn",
      severity: "medium",
      ...agentAuditEvidence(
        label === "plugin file" ? undefined : shown,
        "medium",
        "agent-hook-content-shape",
        lines,
      ),
      detail: `a ${label} contains a command that ${reasons.join("; ")} — verify it is intentional`,
      suggestion: `review ${shown}; a ${label} can run shell when invoked`,
    });
  return rows;
}

function surfaces(
  home: string,
  env: Record<string, unknown>,
  claude: boolean,
): { rows: SecurityCheckResult[]; scanned: number } {
  const rows: SecurityCheckResult[] = [];
  let scanned = 0;
  for (const surface of userSurfaces(home, env)) {
    if (surface.claude && !claude) continue;
    const files: string[] = [];
    filesUnder(surface.dir, SCAN_EXTS, MAX_DEPTH, files);
    for (const f of files) {
      // One descriptor for the check and the read (fstat on it), so the file cannot be swapped.
      const body = readInstructionFile(f);
      if (body === null) continue;
      scanned++;
      rows.push(...surfaceRows(shownIn(surface.shown, surface.dir, f), surface.label, body));
    }
  }
  return { rows, scanned };
}

/** Where an instruction file reaches the agent: every session, or when a plugin is used. */
const EVERY_SESSION = "loaded into every agent session on this machine";
const WHEN_PLUGIN_USED = "in an enabled plugin: an agent reads it when it uses the plugin";

/** One instruction file's findings, as warnings. */
function instructionFindingRows(
  shown: string,
  text: string,
  reach: string = EVERY_SESSION,
): SecurityCheckResult[] {
  return scanInstructionText(shown, text).map((f) => ({
    category: "exposure" as const,
    name: `instruction finding in ${shown}:${f.line}`,
    // A warning to read, not a failure: pattern rules cannot tell a line that quotes an attack
    // to warn against it from the attack (Anthropic's own import-memory skill trips one).
    status: "warn" as const,
    severity: "medium" as const,
    findingSources: [
      { severity: "medium", evidence: reportedSourcePosition(f.file, f.line, f.rule) },
    ],
    detail: `[${f.rule}] ${f.excerpt} (${reach})`,
    suggestion: `read ${shown}; if you did not write this line, find what synced or edited the file`,
  }));
}

function instructionRows(
  home: string,
  env: Record<string, unknown>,
  claude: boolean,
): { rows: SecurityCheckResult[]; read: number } {
  const rows: SecurityCheckResult[] = [];
  let read = 0;
  for (const { abs, shown } of userInstructionFiles(home, env, claude)) {
    const text = readInstructionFile(abs);
    if (text === null) continue;
    read++;
    rows.push(...instructionFindingRows(shown, text));
  }
  return { rows, read };
}

/**
 * One enabled plugin's files: the project audit's analyzers on each, and the instruction rules on
 * its markdown (skills, commands, agents, and the context files a `SessionStart` hook prints).
 * `scanFiles` is false for a Claude plugin when the project audit already read `~/.claude`.
 */
function pluginFileRows(p: UserPlugin, scanFiles: boolean): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  const files: string[] = [];
  filesUnder(p.dir, SCAN_EXTS, MAX_DEPTH, files);
  for (const f of files) {
    const body = readInstructionFile(f);
    if (body === null) continue;
    const shown = `${pluginLabel(p)}: ${relative(p.dir, f).split(sep).join("/")}`;
    if (scanFiles) rows.push(...surfaceRows(shown, "plugin file", body));
    if (extname(f).toLowerCase() === ".md")
      rows.push(...instructionFindingRows(shown, body, WHEN_PLUGIN_USED));
  }
  return rows;
}

/** Every enabled user-level plugin of Claude Code and Codex, audited. */
function userPluginRows(
  root: string,
  home: string,
  env: Record<string, unknown>,
  claude: boolean,
): SecurityCheckResult[] {
  // Run from a project (not the home folder), its settings can turn a Claude Code plugin off.
  const project = claude ? root : undefined;
  const { plugins } = userPlugins(home, env, codexHome(home, env).dir, project);
  return plugins.flatMap((p) => [
    ...pluginFileRows(p, claude || p.harness !== "Claude Code"),
    ...pluginRows(p),
  ]);
}

/**
 * The hooks in `~/.claude/settings.json`, which Claude Code runs in every project. A worm that
 * plants a `SessionStart` hook there survives cloning a fresh repo; run from a project, the audit
 * did not read it (kit-research `supply-chain-2026-fundamentals-vs-kit`). Hook scripts resolve
 * against `root`, the directory the agent starts in.
 */
function userSettingsRows(root: string, home: string): SecurityCheckResult[] {
  return userHookFileRows(root, join(home, ".claude", "settings.json"), "~/.claude/settings.json");
}

/**
 * The hooks in Codex's user-level `hooks.json` (`~/.codex`, or `$CODEX_HOME`), which Codex runs in
 * every project, as Claude Code does `~/.claude/settings.json`. The file has the same shape: `hooks`,
 * then event, then matcher groups of `command` handlers. Tools that manage agents write here: Orca
 * installs its Codex status hook in `~/.codex`. Inline `[hooks]` tables in `config.toml` are not
 * parsed; the secrets scan still reads that file as text.
 */
function codexHookRows(
  root: string,
  home: string,
  env: Record<string, unknown>,
): SecurityCheckResult[] {
  const codex = codexHome(home, env);
  return userHookFileRows(root, join(codex.dir, "hooks.json"), `${codex.shown}/hooks.json`);
}

/**
 * The hooks in Cursor's user-level `~/.cursor/hooks.json`, which Cursor runs in every project. Its
 * entries sit flat under `hooks.<event>[]` (`hookCommands` reads both shapes). A setup prompt that
 * installs a skill pack writes a `subagentStart` hook there (kit-research
 * `100x-engineer-skill-vs-kit`).
 */
function cursorHookRows(root: string, home: string): SecurityCheckResult[] {
  return userHookFileRows(root, join(home, ".cursor", "hooks.json"), "~/.cursor/hooks.json");
}

/** Malware-shaped commands and hook scripts in one user-level JSON hook file. */
function userHookFileRows(root: string, file: string, shown: string): SecurityCheckResult[] {
  const body = readInstructionFile(file);
  if (body === null) return [];
  const rows: SecurityCheckResult[] = auditSettingsCommands(body).map((c) => ({
    category: "exposure",
    name: `malware-shaped command in ${shown} (${c.where})`,
    status: "fail",
    severity: "high",
    ...agentAuditEvidence(shown, "high", "agent-hook-command-shape"),
    detail: `${c.where} ${c.why} — this command runs in every project on this machine`,
    suggestion: `review the ${c.where} command in ${shown}; it runs on every matching event`,
  }));
  return [...rows, ...hookScriptRows(body, root, shown)];
}

/** The user-level MCP configs the user audit reads, from the harness table. */
const USER_MCP = pathsReadBy("agent-audit-user", { surface: "mcp" });

/**
 * Where the user MCP configs are (Claude Code, Codex, Antigravity), and which the project audit
 * already reads. `kit sbom --agent` lists the servers from the same places (`discoverUserMcpServers`).
 */
export function userMcpPlaces(root: string, home: string, env: Record<string, unknown>) {
  // The files come from the harness table: Claude Code's `~/.claude.json`, Codex's `config.toml`,
  // Antigravity's `~/.gemini/config/mcp_config.json`.
  const [claudeRow] = USER_MCP.filter((h) => h.harness === "Claude Code" && h.base === "home");
  const [codexRow] = USER_MCP.filter((h) => h.base === "codex-home");
  const dir = typeof env.CLAUDE_CONFIG_DIR === "string" ? env.CLAUDE_CONFIG_DIR.trim() : "";
  const claudeName = claudeRow!.parts.join("/");
  const claude = dir
    ? { file: join(dir, ...claudeRow!.parts), shown: `$CLAUDE_CONFIG_DIR/${claudeName}` }
    : { file: join(home, ...claudeRow!.parts), shown: shownPath(claudeRow!) };
  const codexDir = codexHome(home, env);
  const codex = {
    file: join(codexDir.dir, ...codexRow!.parts),
    shown: shownPath(codexRow!, codexDir.shown),
  };
  // Other harnesses' user MCP configs at a fixed place under home: Antigravity's mcp_config.json.
  const others = USER_MCP.filter((h) => h.base === "home" && h.harness !== "Claude Code").map(
    (h) => ({ file: join(home, ...h.parts), shown: shownPath(h), key: h.key ?? "mcpServers" }),
  );
  const atHome = sameDir(root, home);
  return {
    root,
    home,
    claude,
    codex,
    others,
    atHomeClaude: atHome && sameDir(dirname(claude.file), root),
    skipCodex: atHome && sameDir(codexDir.dir, join(root, ".codex")),
  };
}

/**
 * Audit the user-level agent surfaces under `home`. When `root` is `home`, the project audit has
 * already read the Claude dirs, so only the Codex ones are read rather than reporting twice.
 */
export function runUserAgentAudit(
  root: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const claude = !sameDir(root, home);
  const s = surfaces(home, env, claude);
  const instructions = instructionRows(home, env, claude);
  const settings = claude ? userSettingsRows(root, home) : [];
  const codexHooks = [...codexHookRows(root, home, env), ...cursorHookRows(root, home)];
  const plugins = userPluginRows(root, home, env, claude);
  const mcp = userMcpRows(userMcpPlaces(root, home, env));
  // One row per user-level hook, malware-shaped or not (src/agent-audit-user-hooks.ts).
  const hooks = userHookInventoryRows(home, codexHome(home, env));
  const rows = [...s.rows, ...instructions.rows, ...settings, ...codexHooks];
  if (rows.length === 0 && (s.scanned > 0 || instructions.read > 0)) {
    rows.push({
      category: "exposure",
      name: "user-level agent surfaces",
      status: "pass",
      detail: `no issues in ${s.scanned} file(s) in the Claude Code and Codex user dirs, ${instructions.read} read as instructions`,
    });
  }
  // Every row here is about the user's home directory, not the repository being checked.
  return [...rows, ...hooks, ...plugins, ...mcp].map((row) => ({
    ...row,
    outsideRepository: true as const,
  }));
}
