/**
 * Agent / MCP / hook auditing — kit-native baseline.
 *
 * Coding-agent config and git hooks are an under-watched supply-chain surface:
 * `.claude.json` / `.mcp.json` / editor MCP configs routinely carry MCP server
 * definitions (and, as we've seen, plaintext API keys), and git hooks run
 * arbitrary shell on every commit/checkout. This audits both, deterministically:
 *
 *  - secrets-in-config : plaintext API keys/tokens committed into an agent/MCP
 *                        config (reuses kit's `findSecrets`; the `.claude.json`
 *                        sk_live leak class).
 *  - cleartext-mcp     : an MCP server pointed at a plain `http://` URL.
 *  - suspicious-hook   : a git hook body with a malware-shaped line (pipe-to-shell,
 *                        base64-decode-to-shell, `/dev/tcp` reverse shell, eval of a
 *                        command substitution).
 *  - settings-command  : the same malware shapes in a Claude `settings.json`
 *                        `statusLine.command` or `hooks[].command` — exec surfaces
 *                        declared inline rather than as a hook file.
 *  - agent-surface     : secrets / inline-MCP / malware shapes in Claude's other
 *                        code surfaces — `.claude/commands`, `.claude/agents`,
 *                        `.claude/skills`, `.claude/plugins`, and Codex's
 *                        `.agents/skills` and `.codex/skills`.
 *
 * Pure analyzers (string in → findings out); `runAgentAudit` is the file-reading wrapper.
 */
import { hookCommands, hookScriptRows } from "./agent-hook-scripts.js";
import { parse as parseToml } from "smol-toml";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  openSync,
  readFileSync,
  readdirSync,
  statSync,
} from "node:fs";
import { resolve, join, relative, extname } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import { findSecrets } from "./utils/redactSecrets.js";
import { mcpLaunchRows } from "./agent-audit-mcp-launch.js";
import { PS_DOWNLOAD_PIPE_IEX, PS_IEX_OF_DOWNLOAD } from "./utils/powershell-download-exec.js";
import { pathsReadBy, projectRel } from "./utils/harness-paths.js";
import { nestedClaudeProjects } from "./agent-nested-claude.js";

/** Plaintext secrets in an agent/MCP config file. */
export function auditConfigSecrets(content: string): { label: string; preview: string }[] {
  return findSecrets(content);
}

/** MCP servers pointed at a cleartext `http://` URL (parsed from a config object). */
export function auditMcpServers(json: string): string[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  const out: string[] = [];
  // Claude/Cursor/VSCode all nest servers under `mcpServers` (or `servers`).
  const containers = [
    (obj as { mcpServers?: Record<string, unknown> })?.mcpServers,
    (obj as { servers?: Record<string, unknown> })?.servers,
    (obj as { mcp?: Record<string, unknown> })?.mcp, // OpenCode nests servers under `mcp`
  ].filter((c): c is Record<string, unknown> => !!c && typeof c === "object");
  for (const servers of containers) {
    for (const [name, def] of Object.entries(servers)) {
      const url = (def as { url?: string })?.url;
      if (typeof url === "string" && url.toLowerCase().startsWith("http:" + "//")) {
        out.push(`${name} → ${url}`);
      }
    }
  }
  return out;
}

/**
 * Fetch-and-execute shapes. Only `curl|wget … | sh|bash|zsh` was matched, so the same download piped
 * into `python3` or `node`, PowerShell's `irm … | iex` (kit runs on Windows), or a download saved and
 * then run (`curl -o f … && sh f`) passed the rule that exists to catch it (kit-research
 * `agent-config-audit-vs-kit`). Lengths are bounded so a long line cannot make a pattern backtrack.
 */
const INTERPRETER = "(?:sudo\\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby|pwsh|powershell)";
const SUSPICIOUS_HOOK_PATTERNS: { re: RegExp; why: string }[] = [
  {
    re: new RegExp(`(curl|wget)\\b[^\\n|]{0,400}\\|\\s*${INTERPRETER}\\b`, "i"),
    why: "pipes a download straight into a shell",
  },
  {
    re: PS_DOWNLOAD_PIPE_IEX,
    why: "pipes a download straight into PowerShell's Invoke-Expression",
  },
  {
    re: PS_IEX_OF_DOWNLOAD,
    why: "evaluates a download with PowerShell's Invoke-Expression",
  },
  {
    // The saved path (group 2) must be what runs next: `curl -o out.json … && node build.js` is not this.
    re: new RegExp(
      `(curl|wget)\\b[^\\n]{0,400}?\\s(?:-o|--output|--output-document)\\s+["']?([^\\s"']{1,200})["']?` +
        `[^\\n]{0,400}?(?:&&|;|\\|\\|)\\s*(?:${INTERPRETER}\\s+|chmod\\s+\\+x\\s+)?(?:\\./)?\\2(?=$|[\\s;&|"'])`,
      "i",
    ),
    why: "downloads a file and runs it",
  },
  {
    re: /base64\s+(-d|--decode|-D)\b[^\n|]*\|\s*(sh|bash|zsh)\b/i,
    why: "base64-decodes into a shell",
  },
  { re: /\/dev\/tcp\//, why: "opens a raw TCP socket (reverse-shell shape)" },
  { re: /eval\s+"?\$\(/, why: "evals a command substitution" },
];

/** Malware-shaped lines in a hook body. Returns the reasons matched. */
export function auditHookBody(content: string): string[] {
  return SUSPICIOUS_HOOK_PATTERNS.filter((p) => p.re.test(content)).map((p) => p.why);
}

/** Lowercased basename of a command path (handles /usr/bin/node, node.exe). */
function baseCmd(command: string): string {
  return (command.split(/[\\/]/).pop() ?? command).replace(/\.exe$/i, "").toLowerCase();
}

/** Interpreters that execute INLINE code via a flag — abnormal for a persistent MCP server. */
const INLINE_EVAL: Record<string, RegExp> = {
  node: /^(-e|--eval)$/,
  bun: /^(-e|--eval)$/,
  deno: /^eval$/,
  python: /^-c$/,
  python3: /^-c$/,
  ruby: /^-e$/,
  perl: /^-e$/,
  sh: /^-c$/,
  bash: /^-c$/,
  zsh: /^-c$/,
};

export interface StdioMcpFinding {
  server: string;
  severity: "high";
  why: string;
}

/**
 * A *stdio* MCP server runs a local `command` (+ args) on every agent startup.
 * We do NOT fail the common-and-legitimate `npx <pkg>` shape (that would fail
 * almost every config — noise is the #1 reason security tooling gets ignored).
 * We fail only the unambiguous abuse shapes: a malware-pattern command line, or
 * an interpreter running INLINE code (a real MCP server is a program, not a
 * `node -e "…"` / `sh -c "…"` one-liner). An `npx`/`uvx` runner without a
 * pinned version, and a server that runs the checkout's own code, get a low
 * warning from `mcpLaunchRows` (`agent-audit-mcp-launch.ts`), so this command and
 * `kit triage skill` both call the same entry unpinned.
 */
export function auditMcpStdio(json: string): StdioMcpFinding[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  const containers = [
    (obj as { mcpServers?: Record<string, unknown> })?.mcpServers,
    (obj as { servers?: Record<string, unknown> })?.servers,
    (obj as { mcp?: Record<string, unknown> })?.mcp, // OpenCode nests servers under `mcp`
  ].filter((c): c is Record<string, unknown> => !!c && typeof c === "object");
  const out: StdioMcpFinding[] = [];
  for (const servers of containers) {
    for (const [name, def] of Object.entries(servers)) {
      const rawCommand = (def as { command?: unknown })?.command;
      let command: string;
      let argv: string[];
      if (typeof rawCommand === "string" && rawCommand) {
        command = rawCommand;
        const rawArgs = (def as { args?: unknown }).args;
        argv = Array.isArray(rawArgs)
          ? rawArgs.filter((a): a is string => typeof a === "string")
          : [];
      } else if (Array.isArray(rawCommand) && typeof rawCommand[0] === "string") {
        // OpenCode array-form: `command: ["node", "-e", "…"]` (bin + args in one array).
        const parts = rawCommand.filter((a): a is string => typeof a === "string");
        command = parts[0];
        argv = parts.slice(1);
      } else {
        continue; // url-based (handled by auditMcpServers) or malformed
      }
      const full = [command, ...argv].join(" ");
      const malware = SUSPICIOUS_HOOK_PATTERNS.find((p) => p.re.test(full));
      if (malware) {
        out.push({ server: name, severity: "high", why: malware.why });
        continue;
      }
      const cmd = baseCmd(command);
      const evalRe = INLINE_EVAL[cmd];
      if (evalRe && argv.some((a) => evalRe.test(a))) {
        out.push({ server: name, severity: "high", why: `runs inline code via \`${cmd}\`` });
      }
    }
  }
  return out;
}

/**
 * Code-execution command strings declared *inside* a Claude `settings.json`:
 *  - `statusLine.command` — a shell command run on every status-line render.
 *  - `hooks.<event>[].hooks[].command` — run on each matched lifecycle event.
 * kit already scans git-hook *files* (`HOOK_DIRS`) for malware, but these
 * in-settings command strings are the same execution surface and were previously
 * unscanned. We reuse the same malware patterns; kit's own `<node> <cli.js> …
 * memory hook` entries are inert here (no malware shape), so no false positive.
 */
export function auditSettingsCommands(json: string): { where: string; why: string }[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  const out: { where: string; why: string }[] = [];
  const check = (cmd: unknown, where: string): void => {
    if (typeof cmd !== "string" || !cmd) return;
    for (const why of auditHookBody(cmd)) out.push({ where, why });
  };
  const statusLine = (obj as { statusLine?: unknown })?.statusLine;
  if (statusLine && typeof statusLine === "object") {
    check((statusLine as { command?: unknown }).command, "statusLine.command");
  }
  for (const [event, cmd] of hookCommands(json)) check(cmd, `hooks.${event}`);
  return out;
}

function result(
  name: string,
  status: SecurityCheckResult["status"],
  detail: string,
  category: SecurityCheckResult["category"],
  severity?: SecurityCheckResult["severity"],
  suggestion?: string,
): SecurityCheckResult {
  return { category, name, status, detail, severity, suggestion };
}

/** True for a URL whose host is this machine: `localhost`, `*.localhost`, 127.0.0.0/8 or `::1`. */
export function isLoopbackUrl(url: string): boolean {
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
  );
}

/**
 * Rows for MCP servers on `http://`. A remote one is a TLS problem. A loopback one is not:
 * there the risk is what the server binds to and whether it asks for a token, which a client
 * config cannot show, so kit names that question instead of telling the user to "use https".
 */
function cleartextMcpRows(rel: string, hits: string[]): SecurityCheckResult[] {
  const urlOf = (hit: string): string => hit.slice(hit.indexOf("→ ") + 2);
  const loopback = hits.filter((h) => isLoopbackUrl(urlOf(h)));
  const remote = hits.filter((h) => !isLoopbackUrl(urlOf(h)));
  const rows: SecurityCheckResult[] = [];
  if (remote.length > 0) {
    rows.push(
      result(
        `cleartext MCP in ${rel}`,
        "warn",
        `${remote.length} MCP server(s) on http://: ${remote.slice(0, 3).join("; ")}`,
        "exposure",
        "medium",
        "use https:// MCP endpoints",
      ),
    );
  }
  if (loopback.length > 0) {
    rows.push(
      result(
        `loopback MCP over http in ${rel}`,
        "warn",
        `${loopback.length} MCP server(s) on this machine over http://: ${loopback.slice(0, 3).join("; ")}`,
        "exposure",
        "low",
        "kit cannot see what the server binds to: check it listens on 127.0.0.1, not 0.0.0.0, or requires a token",
      ),
    );
  }
  return rows;
}

/**
 * The agent configs read for secrets, MCP servers and hooks, from the harness table
 * (src/utils/harness-paths.ts): Claude Code's `.mcp.json` and settings, Codex's `.codex/config.toml`
 * (MCP servers and hooks) and `hooks.json`, Cursor's MCP and hooks, Gemini CLI's settings, OpenCode's
 * `mcp` block, VS Code's MCP file and Factory Droid's hooks. secrets-in-config is format-agnostic
 * (findSecrets reads raw text); the MCP checks read Codex's `[mcp_servers.<name>]` tables through
 * configView.
 */
const CONFIG_FILES = pathsReadBy("agent-audit", {
  surface: ["mcp", "hooks"],
  base: "project",
  shape: "file",
}).map(projectRel);

/**
 * The text the MCP, hook and status-line checks read. Codex keeps hooks in `.codex/config.toml`
 * too (`[[hooks.SessionStart]]`, where kit writes its own gate) and its MCP servers in
 * `[mcp_servers.<name>]`, and the JSON-only checks never saw either (kit-research
 * `uber-skills-at-scale-vs-kit`); the parsed TOML is handed over as JSON, with `mcp_servers` also
 * under `mcpServers`. A file that does not parse is read as text.
 */
function configView(rel: string, content: string): string {
  if (!rel.endsWith(".toml")) return content;
  try {
    const parsed = parseToml(content);
    return JSON.stringify({ ...parsed, mcpServers: parsed.mcp_servers });
  } catch {
    return content;
  }
}

const HOOK_DIRS = [".git/hooks", ".githooks", ".husky"];

/**
 * The harnesses' other code and instruction surfaces, from the harness table: Claude Code's slash
 * commands, subagents, skills and plugins, Codex's `.agents/skills` and `.codex/skills`, and
 * OpenCode's plugins, which are JS/TS that run on load and can hook tool execution. Each can carry a
 * script the agent runs, an MCP server it launches, or a plaintext secret. We scan their files for
 * the same malware shapes, secrets, and MCP declarations as the configs above.
 */
const AGENT_DIRS: { dir: string; label: string }[] = pathsReadBy("agent-audit", {
  surface: ["skills", "commands", "agents", "rules", "plugins"],
  base: "project",
  shape: "dir",
}).map((h) => ({ dir: projectRel(h), label: h.label ?? h.surface }));

/** A nested project's `.claude/` folders: skills, commands, subagents, rules and plugins. */
const NESTED_AGENT_DIRS = AGENT_DIRS.filter((d) => d.dir.startsWith(".claude/"));
/** A nested project's `.claude/settings.json` and `settings.local.json`. */
const NESTED_CONFIG_FILES = CONFIG_FILES.filter((rel) => rel.startsWith(".claude/"));

const SCAN_EXTS = new Set([
  ".md",
  ".mdc", // Cursor rules
  ".json",
  ".jsonc",
  ".sh",
  ".bash",
  ".zsh",
  ".js",
  ".mjs",
  ".cjs",
  ".ts", // OpenCode/TS plugins
  ".py",
  ".rb",
  ".toml",
  ".txt",
]);
const MAX_SCAN_BYTES = 512 * 1024;

/** Collect scannable files under `dir`, bounded in depth (defends against a deep/looped tree). */
function collectFiles(dir: string, maxDepth: number, acc: string[]): void {
  if (maxDepth < 0 || acc.length > 2000) return;
  let entries: { name: string; isDirectory(): boolean; isFile(): boolean }[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) collectFiles(p, maxDepth - 1, acc);
    else if (e.isFile() && SCAN_EXTS.has(extname(e.name).toLowerCase())) acc.push(p);
  }
}

/** Scan Claude's command/agent/skill/plugin dirs for secrets, inline MCP, and malware shapes. */
function scanAgentDirs(
  cwd: string,
  nested: string[],
): { results: SecurityCheckResult[]; scanned: number } {
  const out: SecurityCheckResult[] = [];
  let scanned = 0;
  const dirs = [
    ...AGENT_DIRS,
    ...nested.flatMap((sub) => NESTED_AGENT_DIRS.map((d) => ({ ...d, dir: `${sub}/${d.dir}` }))),
  ];
  for (const { dir, label } of dirs) {
    const dpath = resolve(cwd, dir);
    if (!existsSync(dpath)) continue;
    const files: string[] = [];
    collectFiles(dpath, 5, files);
    for (const fpath of files) {
      let body: string;
      try {
        if (statSync(fpath).size > MAX_SCAN_BYTES) continue;
        body = readFileSync(fpath, "utf8");
      } catch {
        continue;
      }
      scanned++;
      const rel = relative(cwd, fpath);
      const secrets = auditConfigSecrets(body);
      if (secrets.length > 0) {
        const kinds = [...new Set(secrets.map((s) => s.label))].join(", ");
        out.push(
          result(
            `secret in ${label} ${rel}`,
            "fail",
            `${secrets.length} plaintext secret(s) (${kinds}) in an agent ${label} — e.g. ${secrets[0].preview}`,
            "secrets",
            "critical",
            `move it to a vault/env and gitignore ${rel}`,
          ),
        );
      }
      const ext = extname(fpath).toLowerCase();
      if (ext === ".json" || ext === ".jsonc") {
        for (const s of auditMcpStdio(body)) {
          out.push(
            result(
              `risky MCP server "${s.server}" in ${label} ${rel}`,
              "fail",
              `a ${label} declares a stdio MCP server that ${s.why} — it executes when the ${label} loads`,
              "exposure",
              s.severity,
              "verify this MCP server's command; an inline/obfuscated command is a backdoor shape",
            ),
          );
        }
      }
      const reasons = auditHookBody(body);
      if (reasons.length > 0) {
        out.push(
          result(
            `malware-shaped ${label} ${rel}`,
            "warn",
            `an agent ${label} contains a command that ${reasons.join("; ")} — verify it is intentional`,
            "exposure",
            "medium",
            `review ${rel}; a ${label} can run shell when invoked`,
          ),
        );
      }
    }
  }
  return { results: out, scanned };
}

/**
 * A hook file's text, or null when it is not a regular file. The check and the read both go
 * through one open descriptor, so the file cannot be swapped in between. A symlinked hook is
 * still followed (git runs it), and `O_NONBLOCK` keeps a named pipe from waiting for a writer.
 */
function readHookFile(path: string): string | null {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    return fstatSync(fd).isFile() ? readFileSync(fd, "utf8") : null;
  } finally {
    closeSync(fd);
  }
}

/** Git hook files under `cwd` with a malware-shaped line. Read-only; fail-open per file. */
function scanHookDirs(cwd: string): { results: SecurityCheckResult[]; scanned: number } {
  const out: SecurityCheckResult[] = [];
  let scanned = 0;
  for (const dir of HOOK_DIRS) {
    const dpath = resolve(cwd, dir);
    if (!existsSync(dpath)) continue;
    let entries: string[];
    try {
      entries = readdirSync(dpath);
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.endsWith(".sample")) continue;
      try {
        const body = readHookFile(join(dpath, entry));
        if (body === null) continue;
        scanned++;
        const reasons = auditHookBody(body);
        if (reasons.length > 0) {
          out.push(
            result(
              `suspicious hook ${dir}/${entry}`,
              "fail",
              `hook ${reasons.join("; ")}`,
              "exposure",
              "high",
              "review the hook; a compromised hook runs on every git operation",
            ),
          );
        }
      } catch {
        continue;
      }
    }
  }
  return { results: out, scanned };
}

/** One agent config's rows. `root` is where its scripts resolve; `rel` is how it is shown. */
function configRows(root: string, rel: string, content: string): SecurityCheckResult[] {
  const out: SecurityCheckResult[] = [];
  const secrets = auditConfigSecrets(content);
  if (secrets.length > 0) {
    const kinds = [...new Set(secrets.map((s) => s.label))].join(", ");
    out.push(
      result(
        `secret in ${rel}`,
        "fail",
        `${secrets.length} plaintext secret(s) (${kinds}) in an agent config — e.g. ${secrets[0].preview}`,
        "secrets",
        "critical",
        `move it to a vault/env and gitignore ${rel}`,
      ),
    );
  }
  const view = configView(rel, content);
  out.push(...cleartextMcpRows(rel, auditMcpServers(view)));
  for (const s of auditMcpStdio(view)) {
    out.push(
      result(
        `risky MCP server "${s.server}" in ${rel}`,
        "fail",
        `stdio MCP server ${s.why} — it executes on every agent startup`,
        "exposure",
        s.severity,
        "verify this MCP server's command; an inline/obfuscated command is a backdoor shape",
      ),
    );
  }
  out.push(...mcpLaunchRows(view, root, rel));
  out.push(...hookScriptRows(view, root, rel));
  for (const c of auditSettingsCommands(view)) {
    out.push(
      result(
        `malware-shaped command in ${rel} (${c.where})`,
        "fail",
        `${c.where} ${c.why} — this command executes automatically`,
        "exposure",
        "high",
        `review the ${c.where} command in ${rel}; it runs on every matching event, like a hook`,
      ),
    );
  }
  return out;
}

/**
 * The configs under `cwd`, then the `.claude/` configs of each nested project (`apps/web/.claude/
 * settings.json`), which apply to a session started there (decision-sweep Wave 2, item 2.2).
 */
function scanConfigs(
  cwd: string,
  nested: string[],
): { results: SecurityCheckResult[]; scanned: number } {
  const out: SecurityCheckResult[] = [];
  let scanned = 0;
  const places = [
    { root: cwd, prefix: "", files: CONFIG_FILES },
    ...nested.map((sub) => ({
      root: join(cwd, ...sub.split("/")),
      prefix: `${sub}/`,
      files: NESTED_CONFIG_FILES,
    })),
  ];
  for (const { root, prefix, files } of places) {
    for (const rel of files) {
      const path = resolve(root, rel);
      if (!existsSync(path)) continue;
      let content: string;
      try {
        content = readFileSync(path, "utf8");
      } catch {
        continue;
      }
      scanned++;
      out.push(...configRows(root, `${prefix}${rel}`, content));
    }
  }
  return { results: out, scanned };
}

/** Audit agent/MCP configs + git hooks under `cwd`. Read-only; fail-open per file. */
export function runAgentAudit(cwd: string): SecurityCheckResult[] {
  const nested = nestedClaudeProjects(cwd);
  const configs = scanConfigs(cwd, nested);
  const out: SecurityCheckResult[] = [...configs.results];

  const hooks = scanHookDirs(cwd);
  out.push(...hooks.results);

  const agent = scanAgentDirs(cwd, nested);
  out.push(...agent.results);

  if (out.length === 0) {
    out.push(
      result(
        "agent-audit",
        "pass",
        `no issues in ${configs.scanned} agent config(s) + ${hooks.scanned} git hook file(s) + ${agent.scanned} command/agent/skill/plugin file(s)`,
        "exposure",
      ),
    );
  }
  return out;
}
