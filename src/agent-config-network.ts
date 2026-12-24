/**
 * The signed `[scope].egress` list as the agent's own sandbox allowlist (owner decision B336).
 *
 * `gate-egress` reads a command's text, so a program that opens its own sockets passes it. Claude
 * Code's sandbox holds such a program to `sandbox.network.allowedDomains`. `kit agent-config
 * --broker-gate` writes the hosts of the VERIFIED scope there, so both layers allow one list.
 *
 * Syntax, from https://code.claude.com/docs/en/settings-reference (read 2026-12-24): an entry
 * without a wildcard matches only that host and `*.h.example` only subdomains, "list both" for a
 * domain and its subdomains. A scope's `.h.example` covers both, so it becomes two entries.
 *
 * What it does not do:
 *   - block by itself. A host outside the list is decided by the permission mode until
 *     `strictAllowlist` is on in user or managed settings, which no repository file can set; the
 *     `Claude Code sandbox network` line says so.
 *   - remove an entry. A host in the list that the scope does not cover is named, never deleted: it
 *     may be the user's own.
 *   - write anything for Codex. Its workspace-write sandbox has no network until
 *     `sandbox_workspace_write.network_access` is on, and that key opens every host unless the
 *     experimental `features.network_proxy` also runs. Off is stricter than any list, so kit says
 *     that and leaves it. Other harnesses are not covered.
 */
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { checkEgress } from "./exec-broker/decisions.js";
import { profileBrokerPolicy } from "./exec-broker/profile-policy.js";

const FILE = ".claude/settings.json";

/** The allowlist entries that cover exactly what the scope covers. */
export function sandboxDomains(egress: readonly string[]): string[] {
  const entries = egress
    .map((e) => e.trim().toLowerCase())
    .flatMap((e) => (e.startsWith(".") ? [e.slice(1), `*${e}`] : [e]));
  return [...new Set(entries.filter((e) => e !== "" && e !== "*."))];
}

/** Whether the scope covers a list entry: `*.h.example` needs the suffix, a host is checked as one. */
function inScope(entry: string, allow: string[]): boolean {
  if (!entry.startsWith("*")) return checkEgress(entry, { allow }).ok;
  const suffix = entry.slice(1).toLowerCase();
  return allow.some((a) => a.startsWith(".") && suffix.endsWith(a.toLowerCase()));
}

export interface SandboxDomainsResult {
  action: "updated" | "unchanged" | "skipped" | "failed";
  added: string[];
  /** Entries already in the file that the signed scope does not cover. */
  outside: string[];
  detail?: string;
}

const isTable = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** The table at `key`, created when absent; null when something else is there. */
function tableAt(parent: Record<string, unknown>, key: string): Record<string, unknown> | null {
  parent[key] ??= {};
  const value = parent[key];
  return isTable(value) ? value : null;
}

/** Merge `domains` into a settings text; a text of another shape is an error, never replaced. */
export function mergeSandboxDomains(
  text: string,
  domains: string[],
): { next: string; list: string[]; added: string[] } | { error: string } {
  let settings: unknown;
  try {
    settings = JSON.parse(text);
  } catch {
    return { error: `${FILE} is not valid JSON; left as it is` };
  }
  const sandbox = isTable(settings) ? tableAt(settings, "sandbox") : null;
  const network = sandbox && tableAt(sandbox, "network");
  const list = network && (network.allowedDomains ??= []);
  if (!Array.isArray(list) || !list.every((d) => typeof d === "string")) {
    return { error: `sandbox.network in ${FILE} has an unexpected shape; left as it is` };
  }
  const before = [...list];
  const added = domains.filter((d) => !before.includes(d));
  list.push(...added);
  return { next: JSON.stringify(settings, null, 2) + "\n", list: before, added };
}

/** Why the list is not written here, or null when it may be. */
async function skipReason(cwd: string, platform: NodeJS.Platform): Promise<string | null> {
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return "read-only mode";
  if (platform === "win32") return "Claude Code's sandbox does not run on native Windows";
  return existsSync(resolve(cwd, FILE)) ? null : `no ${FILE}`;
}

/** Write the verified scope's hosts to the project's Claude Code sandbox allowlist. Idempotent. */
export async function installSandboxDomains(
  cwd: string = process.cwd(),
  platform: NodeJS.Platform = process.platform,
): Promise<SandboxDomainsResult> {
  const none = { added: [], outside: [] };
  const skip = await skipReason(cwd, platform);
  if (skip) return { ...none, action: "skipped", detail: skip };
  const { policy } = await profileBrokerPolicy(cwd);
  if (!policy) {
    const detail = "no verified [scope]; sign one with `kit profile sign`, then run this again";
    return { ...none, action: "skipped", detail };
  }
  const path = resolve(cwd, FILE);
  try {
    const merged = mergeSandboxDomains(
      await readFile(path, "utf-8"),
      sandboxDomains(policy.egress.allow),
    );
    if ("error" in merged) return { ...none, action: "failed", detail: merged.error };
    const outside = merged.list.filter((d) => !inScope(d, policy.egress.allow));
    if (merged.added.length === 0) return { action: "unchanged", added: [], outside };
    await writeFile(path, merged.next, "utf-8");
    return { action: "updated", added: merged.added, outside };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ...none, action: "failed", detail };
  }
}

/** The `kit agent-config --broker-gate` lines on the agents' own network settings. */
export function describeSandboxDomains(r: SandboxDomainsResult): string[] {
  const lead: Record<SandboxDomainsResult["action"], string> = {
    updated: `✓ Claude Code sandbox: ${r.added.length} host(s) of the signed scope → sandbox.network.allowedDomains in ${FILE}`,
    unchanged: `= Claude Code sandbox already allows the signed scope's hosts (${FILE})`,
    skipped: `· Claude Code sandbox allowlist not written: ${r.detail}`,
    failed: `! Claude Code sandbox allowlist not written: ${r.detail}`,
  };
  const lines = [lead[r.action]];
  if (r.outside.length > 0) {
    lines.push(
      `! sandbox.network.allowedDomains also lists ${r.outside.join(", ")}, outside the signed scope; remove what is not yours`,
    );
  }
  lines.push(
    "· Codex: nothing written; its workspace-write sandbox has no network unless sandbox_workspace_write.network_access is on",
  );
  return lines;
}
