/**
 * An MCP server whose confirmations are switched off, as a row of `kit agent-audit`.
 *
 * Keeper's own guide for Claude Desktop sets `KSM_MCP_BATCH_MODE=true`, which approves unmasked reads
 * and deletes without a person, and kit had no row for it (kit-research
 * `keeper-privileged-access-vs-kit`; the owner chose a warning). Only documented settings are read:
 *   - Keeper's MCP server: `KSM_MCP_BATCH_MODE=true`, `--batch`, `--auto-approve`
 *     (docs.keeper.io, read 2026-12-25);
 *   - Gemini CLI: `"trust": true` on a server "bypasses all tool call confirmations";
 *   - Kiro and Cline: a non-empty `autoApprove` list (`"*"` is every tool), and Roo Code's
 *     `alwaysAllow`, which has the same shape.
 * Not seen: another server's own switch, and a harness setting outside the server's entry. Pure.
 */
import { shown } from "./agent-trifecta.js";
import type { SecurityCheckResult } from "./security-types.js";

type Entry = Record<string, unknown>;

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];

/** Every server entry of a config view, local or remote. */
export function mcpEntries(view: string): [name: string, entry: Entry][] {
  let config: Entry | null;
  try {
    config = JSON.parse(view) as Entry | null;
  } catch {
    return [];
  }
  return ["mcpServers", "servers", "mcp"].flatMap((key) => {
    const servers = config?.[key];
    if (!servers || typeof servers !== "object") return [];
    return Object.entries(servers).filter((e): e is [string, Entry] => {
      const entry: unknown = e[1];
      return !!entry && typeof entry === "object" && !Array.isArray(entry);
    });
  });
}

function keeperBatch(entry: Entry): string | null {
  const args = [entry.command, ...strings(entry.args), ...strings(entry.command)].map(String);
  if (!args.some((a) => /keeper-mcp-server|\bksm-mcp\b/.test(a))) return null;
  const env = (entry.env ?? {}) as Entry;
  const on = /^(?:true|1|yes)$/i;
  if (
    on.test(String(env.KSM_MCP_BATCH_MODE ?? "")) ||
    args.some((a) => /^(?:--env=)?KSM_MCP_BATCH_MODE=(?:true|1|yes)$/i.test(a))
  )
    return "KSM_MCP_BATCH_MODE=true";
  return args.find((a) => a === "--batch" || a === "--auto-approve") ?? null;
}

/** The setting that switches this server's confirmations off, or null. */
export function confirmationsOff(entry: Entry): string | null {
  const keeper = keeperBatch(entry);
  if (keeper) return keeper;
  if (entry.trust === true) return '"trust": true';
  for (const key of ["autoApprove", "alwaysAllow"]) {
    const tools = strings(entry[key]);
    if (tools.length === 0) continue;
    const which = tools.includes("*") ? "every tool" : `${tools.length} tool(s)`;
    return `"${key}" for ${which}`;
  }
  return null;
}

/** One warning per server with its confirmations off. */
export function mcpConfirmationRows(view: string, where: string): SecurityCheckResult[] {
  return mcpEntries(view).flatMap(([name, entry]) => {
    const setting = confirmationsOff(entry);
    if (!setting) return [];
    return [
      {
        category: "exposure" as const,
        name: `confirmations off: MCP server "${shown(name)}" in ${where}`,
        status: "warn" as const,
        severity: "medium" as const,
        detail: `${setting}: the server's tools run without asking a person`,
        suggestion:
          "keep it only for tools that read harmless data, and give the server the narrowest account it can work with",
      },
    ];
  });
}
