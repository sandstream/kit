/**
 * The agent fetch tools `kit gate-egress` reads besides shell commands.
 *
 * Claude Code's `WebFetch` sends the address at `tool_input.url` (https://code.claude.com/docs/en/hooks,
 * "WebFetch" tool input). An agent reaches the network through it without a shell, so a gate that
 * read only Bash and PowerShell left the signed `[scope].egress` open to every WebFetch call.
 *
 * The host is read with the WHATWG URL parser and only `hostname` is compared, so userinfo
 * (`https://allowed@evil/`), a fragment or backslash before an `@`, ports, letter case and IDN
 * homographs (punycode) cannot make an off-scope host look allowed. A URL that is not an absolute
 * `http(s)` URL is denied: the gate cannot say where it goes.
 */
import { checkEgress } from "../exec-broker/decisions.js";

/** The `tool_input.url` of a WebFetch call, or `null` when the payload is not one. */
export function fetchToolCall(payload: unknown): { url: unknown } | null {
  if (!payload || typeof payload !== "object") return null;
  const p = payload as { tool_name?: unknown; tool_input?: unknown };
  if (p.tool_name !== "WebFetch") return null;
  const input = p.tool_input;
  return { url: input && typeof input === "object" ? (input as { url?: unknown }).url : undefined };
}

/** The lowercased, punycoded host of an absolute http(s) URL, or `null`. */
function fetchUrlHost(url: unknown): string | null {
  if (typeof url !== "string") return null;
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.hostname.length > 0 ? u.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

/**
 * Why a WebFetch of `url` is denied, or `null` when it may go. `allow` is the verified
 * `[scope].egress` list, or `null` when there is no verified scope: a wired gate then grants nothing.
 */
export function fetchEgressDenial(url: unknown, allow: string[] | null): string | null {
  const host = fetchUrlHost(url);
  if (host === null) {
    const shown = (JSON.stringify(url) ?? String(url)).slice(0, 200);
    return `WebFetch URL ${shown} is not an absolute http(s) URL kit can read, so its host cannot be checked (fail-closed)`;
  }
  if (allow === null) {
    return `network egress to ${host} denied — no verified scope/RoE (unsigned, tampered, or missing); a wired egress-gate grants nothing`;
  }
  return checkEgress(host, { allow }).ok
    ? null
    : `host(s) outside the signed egress scope: ${host}`;
}

/**
 * The fetch tools gate-egress does not read, printed by `kit agent-config --broker-gate` and kept
 * in docs/ENFORCEMENT_AND_AUDIT.md. Codex's WebSearch is a hosted tool: its hooks page says hosted
 * tools "don't use the local function-tool hook path" (learn.chatgpt.com/docs/hooks, read
 * 2026-12-05), so no hook can see it.
 */
export const UNGATED_FETCH_TOOLS =
  "gate-egress reads Claude Code's Bash, PowerShell and WebFetch tools and Codex's Bash tool (shell and exec_command calls) only. Not gated: Claude Code's WebSearch and MCP fetch tools; Codex's MCP tools, and Codex's WebSearch is a hosted tool that runs no PreToolUse hook at all; and every fetch or browser tool of Cursor, Cline, Gemini CLI, OpenCode, Kiro, Amazon Q, Factory Droid, Augment and Antigravity, where gate-egress is not wired";
