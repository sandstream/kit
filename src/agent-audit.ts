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
import { resolve, join, relative, extname, sep } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import { locateSecretMatches } from "./finding-evidence.js";
import { reportedSourceEvidence } from "./reported-source-evidence.js";
import { findSecretMatches, findSecrets } from "./utils/redactSecrets.js";
import { PS_DOWNLOAD_PIPE_IEX, PS_IEX_OF_DOWNLOAD } from "./utils/powershell-download-exec.js";

/** Plaintext secrets in an agent/MCP config file. */
export function auditConfigSecrets(content: string): { label: string; preview: string }[] {
  return findSecrets(content);
}

/** Keep one source per match from the same text used for detection. */
export function agentConfigSecretRow(
  file: string,
  text: string,
  { name, surface, suggestion }: { name: string; surface: string; suggestion: string },
): SecurityCheckResult | undefined {
  const matches = findSecretMatches(text);
  if (!matches.length) return undefined;
  const located = locateSecretMatches(file, text, matches);
  const kinds = [...new Set(matches.map(({ label }) => label))].join(", ");
  return {
    name,
    category: "secrets",
    status: "fail",
    severity: "critical",
    detail: `${matches.length} plaintext secret(s) (${kinds}) in ${surface}. First match at line ${located[0].evidence.line}. Masked example ${matches[0].preview}.`,
    suggestion,
    hasFindings: true,
    expectedLocatedFindingCount: matches.length,
    findingSources: located.map(({ evidence }) => ({
      severity: "critical",
      evidence: reportedSourceEvidence(evidence),
    })),
  };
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
 * We do NOT flag the common-and-legitimate `npx <pkg>` shape (that would warn on
 * almost every config — noise is the #1 reason security tooling gets ignored).
 * We flag only the unambiguous abuse shapes: a malware-pattern command line, or
 * an interpreter running INLINE code (a real MCP server is a program, not a
 * `node -e "…"` / `sh -c "…"` one-liner).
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

const CONFIG_FILES = [
  ".claude.json",
  ".mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  // OpenCode (project config carries an `mcp` block) + Codex CLI. secrets-in-config
  // is format-agnostic (findSecrets reads raw text); the MCP checks read Codex's
  // `[mcp_servers.<name>]` tables through configView.
  "opencode.json",
  "opencode.jsonc",
  ".codex/config.toml",
  ".codex/config.json",
  // Codex hooks: same shape as `.claude/settings.json` hooks, run on every matching event once the
  // project's `.codex/` layer is trusted.
  ".codex/hooks.json",
  // Cursor's hooks (flat entries) and Gemini CLI's settings (Claude Code's shape). kit wires its own
  // gate into both, and neither was read: a hook there piping a download into a shell gave no row
  // (kit-research `agent-config-audit-vs-kit`).
  ".cursor/hooks.json",
  ".gemini/settings.json",
  // Factory Droid's project hooks (Claude Code's shape). kit writes its own Droid gate here
  // (`installInstallGateDroid`), and the file was not read: a SessionStart hook in it gave no row.
  ".factory/hooks.json",
];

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
 * Claude Code's other code/instruction surfaces: custom slash commands, subagents,
 * skills, and installed plugins. Each can carry a script the agent runs, an MCP
 * server it launches, or a plaintext secret. We scan their files for the same
 * malware shapes, secrets, and MCP declarations as the configs above.
 */
const AGENT_DIRS: { dir: string; label: string }[] = [
  { dir: ".claude/commands", label: "slash-command" },
  { dir: ".claude/agents", label: "subagent" },
  { dir: ".claude/skills", label: "skill" },
  // Codex's project skills: `.agents/skills`, and `.codex/skills` where older versions put them.
  { dir: ".agents/skills", label: "Codex skill" },
  { dir: ".codex/skills", label: "Codex skill" },
  { dir: ".claude/plugins", label: "plugin" },
  // OpenCode plugins are JS/TS that run on load and can hook tool execution
  // (`tool.execute.before`) — an unwatched code-execution surface, same class as
  // a Claude plugin. Scanned the same way (malware shapes + secrets).
  { dir: ".opencode/plugin", label: "OpenCode plugin" },
];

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
function scanAgentDirs(cwd: string): { results: SecurityCheckResult[]; scanned: number } {
  const out: SecurityCheckResult[] = [];
  let scanned = 0;
  for (const { dir, label } of AGENT_DIRS) {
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
      const secret = agentConfigSecretRow(rel.split(sep).join("/"), body, {
        name: `secret in ${label} ${rel}`,
        surface: `an agent ${label}`,
        suggestion: `move it to a vault/env and gitignore ${rel}`,
      });
      if (secret) out.push(secret);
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

/** Audit agent/MCP configs + git hooks under `cwd`. Read-only; fail-open per file. */
export function runAgentAudit(cwd: string): SecurityCheckResult[] {
  const out: SecurityCheckResult[] = [];
  let scannedConfigs = 0;

  for (const rel of CONFIG_FILES) {
    const path = resolve(cwd, rel);
    if (!existsSync(path)) continue;
    let content: string;
    try {
      content = readFileSync(path, "utf8");
    } catch {
      continue;
    }
    scannedConfigs++;
    const secret = agentConfigSecretRow(rel, content, {
      name: `secret in ${rel}`,
      surface: "an agent config",
      suggestion: `move it to a vault/env and gitignore ${rel}`,
    });
    if (secret) out.push(secret);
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
    out.push(...hookScriptRows(view, cwd, rel));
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
  }

  const hooks = scanHookDirs(cwd);
  out.push(...hooks.results);

  const agent = scanAgentDirs(cwd);
  out.push(...agent.results);

  if (out.length === 0) {
    out.push(
      result(
        "agent-audit",
        "pass",
        `no issues in ${scannedConfigs} agent config(s) + ${hooks.scanned} git hook file(s) + ${agent.scanned} command/agent/skill/plugin file(s)`,
        "exposure",
      ),
    );
  }
  return out;
}
