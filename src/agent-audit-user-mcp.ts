/**
 * User-level MCP servers, through the rules the project audit applies to `.mcp.json`.
 *
 * `claude mcp add` writes to `~/.claude.json`: user scope under top-level `mcpServers`, local scope
 * under `projects["<path>"].mcpServers` (code.claude.com/docs/en/mcp, read 2026-12-05). `codex mcp
 * add` writes to the Codex home's `config.toml` `[mcp_servers.<name>]` (learn.chatgpt.com/docs/
 * extend/mcp, read 2026-12-05). Antigravity's App, IDE and CLI read `~/.gemini/config/mcp_config.json`
 * `mcpServers` (antigravity.google/docs/mcp, read 2026-12-11). All run at every session start, and no kit surface read them: an
 * `npx -y` server there gave `no issues in 0 agent config(s)` (kit-research `safe-anything-vs-kit`;
 * decision-sweep-2026-12-04 Wave 2, item 2.3).
 *
 * Each server definition goes through the existing rules: the malware and inline-code shapes
 * (`auditMcpStdio`), cleartext `http://` (`auditMcpServers`, loopback named apart), the launch
 * rules (`mcpLaunchRows`: unpinned runner, repository code), and the secret rules (`findSecrets`).
 * Only the server definitions are read for secrets: `~/.claude.json` also holds the user's own
 * account state, which is not an MCP leak. A secret is named by its kind and server, never by any
 * part of its value.
 */
import { parse as parseToml } from "smol-toml";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { relative, sep } from "node:path";
import { auditMcpServers, auditMcpStdio, isLoopbackUrl } from "./agent-audit.js";
import { mcpLaunchRows } from "./agent-audit-mcp-launch.js";
import type { SecurityCheckResult } from "./security-types.js";
import { findSecrets } from "./utils/redactSecrets.js";

/** `~/.claude.json` keeps project history too, so it can be far larger than an instruction file. */
const MAX_CONFIG_BYTES = 64 * 1024 * 1024;

/** The file's text; null when it is absent; `unreadable` when it exists and cannot be read whole. */
function readConfig(path: string): string | null | "unreadable" {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? null : "unreadable";
  }
  try {
    const st = fstatSync(fd);
    return st.isFile() && st.size <= MAX_CONFIG_BYTES ? readFileSync(fd, "utf8") : "unreadable";
  } catch {
    return "unreadable";
  } finally {
    closeSync(fd);
  }
}

/** One block of servers: where it sits, how it is shown, and where its relative paths resolve. */
export interface ServerBlock {
  shown: string;
  servers: Record<string, unknown>;
  root: string;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

/** `/home/me/app` as `~/app`; any other path as it is. */
function homeShown(home: string, path: string): string {
  const rel = relative(home, path);
  if (rel === "") return "~";
  return rel.startsWith("..") || rel.includes(":") ? path : `~/${rel.split(sep).join("/")}`;
}

/** The server blocks of `~/.claude.json`: user scope, then each project's local scope. */
export function claudeServerBlocks(
  text: string,
  shown: string,
  home: string,
  root: string,
  userScope = true,
): ServerBlock[] | null {
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObject(obj)) return null;
  const blocks: ServerBlock[] = [];
  if (userScope && isObject(obj.mcpServers))
    blocks.push({ shown: `${shown} mcpServers`, servers: obj.mcpServers, root });
  if (isObject(obj.projects)) {
    for (const [path, project] of Object.entries(obj.projects)) {
      if (!isObject(project) || !isObject(project.mcpServers)) continue;
      const where = `${shown} projects["${homeShown(home, path)}"].mcpServers`;
      blocks.push({ shown: where, servers: project.mcpServers, root: path });
    }
  }
  return blocks;
}

/** The servers under `key` in a JSON MCP config such as Antigravity's `mcp_config.json`. */
export function jsonServerBlocks(
  text: string,
  shown: string,
  root: string,
  key = "mcpServers",
): ServerBlock[] | null {
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObject(obj)) return null;
  const servers = obj[key];
  return isObject(servers) ? [{ shown: `${shown} ${key}`, servers, root }] : [];
}

/** The `[mcp_servers]` block of Codex's `config.toml`. */
export function codexServerBlocks(text: string, shown: string, root: string): ServerBlock[] | null {
  try {
    const parsed = parseToml(text);
    return isObject(parsed.mcp_servers)
      ? [{ shown: `${shown} [mcp_servers]`, servers: parsed.mcp_servers, root }]
      : [];
  } catch {
    return null;
  }
}

function row(
  status: "fail" | "warn" | "pass",
  name: string,
  detail: string,
  extra: Partial<SecurityCheckResult> = {},
): SecurityCheckResult {
  return { category: "exposure", status, name, detail, ...extra };
}

/** Secret kinds in each server's definition, by server. No part of a value is kept. */
function secretRows(block: ServerBlock): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const [server, def] of Object.entries(block.servers)) {
    const kinds = [...new Set(findSecrets(JSON.stringify(def ?? {})).map((s) => s.label))];
    if (kinds.length === 0) continue;
    rows.push(
      row(
        "fail",
        `secret in MCP server "${server}" in ${block.shown}`,
        `plaintext secret(s) (${kinds.join(", ")}) in a user-level MCP server, loaded in every session it applies to`,
        {
          category: "secrets",
          severity: "critical",
          suggestion: "move it to an environment variable or vault reference and rotate it",
        },
      ),
    );
  }
  return rows;
}

function cleartextRows(block: ServerBlock, view: string): SecurityCheckResult[] {
  return auditMcpServers(view).map((hit) => {
    const url = hit.slice(hit.indexOf("→ ") + 2);
    const loopback = isLoopbackUrl(url);
    return row(
      "warn",
      `${loopback ? "loopback MCP over http" : "cleartext MCP"} in ${block.shown}`,
      `MCP server on http://: ${hit}`,
      {
        severity: loopback ? "low" : "medium",
        suggestion: loopback
          ? "kit cannot see what the server binds to: check it listens on 127.0.0.1 or requires a token"
          : "use https:// MCP endpoints",
      },
    );
  });
}

/** Every row for one block of servers, or one pass row naming what was read. */
export function serverBlockRows(block: ServerBlock): SecurityCheckResult[] {
  const view = JSON.stringify({ mcpServers: block.servers });
  const rows = [
    ...secretRows(block),
    ...cleartextRows(block, view),
    ...auditMcpStdio(view).map((s) =>
      row(
        "fail",
        `risky MCP server "${s.server}" in ${block.shown}`,
        `stdio MCP server ${s.why}: it runs at every session start`,
        {
          severity: s.severity,
          suggestion:
            "verify this MCP server's command; an inline or obfuscated command is a backdoor shape",
        },
      ),
    ),
    ...mcpLaunchRows(view, block.root, block.shown),
  ];
  const n = Object.keys(block.servers).length;
  return rows.length > 0 || n === 0
    ? rows
    : [row("pass", `user MCP servers in ${block.shown}`, `${n} server(s) read: no issue`)];
}

/** A config that exists and could not be read or parsed: named, so no row is not read as a pass. */
function unreadRow(shown: string): SecurityCheckResult {
  return row(
    "warn",
    `user MCP config not read: ${shown}`,
    `${shown} exists but could not be read or parsed, so its MCP servers were not checked`,
    {
      severity: "low",
      suggestion: `check ${shown} is valid and readable`,
    },
  );
}

/** The server blocks of one config: [] when it is absent, null when it cannot be read or parsed. */
export function configBlocks(
  file: string,
  blocks: (text: string) => ServerBlock[] | null,
): ServerBlock[] | null {
  const text = readConfig(file);
  if (text === null) return [];
  return text === "unreadable" ? null : blocks(text);
}

function configRows(
  file: string,
  shown: string,
  blocks: (text: string) => ServerBlock[] | null,
): SecurityCheckResult[] {
  const found = configBlocks(file, blocks);
  return found === null ? [unreadRow(shown)] : found.flatMap(serverBlockRows);
}

/**
 * Rows for the user-level MCP configs of Claude Code, Codex and Antigravity. Run from the home directory, the
 * project audit already reads `~/.claude.json`'s top-level servers (`atHomeClaude`) and
 * `~/.codex/config.toml` (`skipCodex`), so those are not read twice.
 */
export function userMcpRows(opts: {
  root: string;
  home: string;
  claude: { file: string; shown: string };
  codex: { file: string; shown: string };
  atHomeClaude: boolean;
  skipCodex: boolean;
  /** JSON configs at a fixed home path: Antigravity's `~/.gemini/config/mcp_config.json`. */
  others?: readonly { file: string; shown: string; key: string }[];
}): SecurityCheckResult[] {
  const { root, home, claude, codex } = opts;
  const codexShown = codex.shown;
  return [
    ...configRows(claude.file, claude.shown, (t) =>
      claudeServerBlocks(t, claude.shown, home, root, !opts.atHomeClaude),
    ),
    ...(opts.skipCodex
      ? []
      : configRows(codex.file, codexShown, (t) => codexServerBlocks(t, codexShown, root))),
    ...(opts.others ?? []).flatMap((o) =>
      configRows(o.file, o.shown, (t) => jsonServerBlocks(t, o.shown, root, o.key)),
    ),
  ];
}
