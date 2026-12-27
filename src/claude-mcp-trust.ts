/**
 * The `project MCP servers trusted unseen` row of `kit check`: Claude Code starts every server a
 * project's `.mcp.json` names, now and after the next pull, without asking (the owner's decision of
 * 2026-12-26; kit-research `safe-anything-vs-kit`).
 *
 * code.claude.com/docs/en/settings-reference (read 2026-12-26): `enableAllProjectMcpServers` "Approve
 * every MCP server defined in project `.mcp.json` files without a prompt", scope "Any file"; a `false`
 * in a higher-precedence file overrides a `true`. Claude Code writes it itself when a person answers
 * the first server's question with "all", so the row warns and does not fail. `enabledMcpjsonServers`,
 * which names the servers, is the narrow form and gets no row.
 *
 * Not read: `--settings` on a command line, server-managed settings, and whether the folder is trusted
 * (in one that is not, Claude Code ignores the shared project file).
 */
import type { SecurityCheckResult } from "./security-types.js";

/** `win` is the settings file whose value counts, or null when no file sets one. */
export function claudeMcpTrustRow(win: { file: string; on: boolean } | null): SecurityCheckResult {
  const base = { category: "exposure" as const, name: "project MCP servers trusted unseen" };
  if (!win?.on) {
    return {
      ...base,
      status: "pass",
      detail: "Claude Code asks before it starts a new project server",
    };
  }
  return {
    ...base,
    status: "warn",
    severity: "low",
    detail: `"enableAllProjectMcpServers": true in ${win.file}: Claude Code starts every server .mcp.json names without asking, also one a later commit adds`,
    suggestion:
      'remove it and name the servers you use in "enabledMcpjsonServers"; Claude Code then asks about a new one',
  };
}
