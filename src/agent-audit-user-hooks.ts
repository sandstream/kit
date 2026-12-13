/**
 * An inventory of the user-level hooks each agent runs in every project, and their digests for the
 * user-level baseline.
 *
 * kit-research `100x-engineer-skill-vs-kit`: a setup step added a `PreToolUse` `Bash` hook to
 * `~/.claude/settings.json` that sees and rewrites every shell command. `kit agent-audit` read the
 * file only for malware shapes, so a hook with none got no row, and the user-level baseline did not
 * cover the file: a second hook added later was not reported either.
 *
 * Each hook in a user-level hook file the user audit reads (`~/.claude/settings.json`, Codex's
 * `hooks.json`, from the harness table) gets one informational row: harness, event, matcher and
 * command, the command on one line, secrets redacted and cut at `MAX_COMMAND` characters. It is an
 * inventory, not a finding: nothing here fails or warns. The baseline digest of such a file covers
 * its hooks only, so a new or changed hook shows as a change and an unrelated setting does not.
 * Codex `[hooks]` tables inline in `config.toml` are not parsed.
 */
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { readInstructionFile } from "./instruction-scan.js";
import { pathsReadBy, shownPath, type HarnessPath } from "./utils/harness-paths.js";
import { redactSecrets } from "./utils/redactSecrets.js";

/** One hook as a harness declares it. */
export interface HookEntry {
  event: string;
  matcher?: string;
  command: string;
}

/** One user-level hook file: which harness reads it, where it is, and how it is shown. */
export interface UserHookFile {
  harness: string;
  abs: string;
  shown: string;
}

/** The longest command shown in a row; the rest is cut with `…`. */
export const MAX_COMMAND = 120;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | undefined =>
  typeof v === "string" && v.length > 0 ? v : undefined;

/** The entries of one group: nested `hooks[]` under a matcher (Claude Code, Codex) or flat (Cursor). */
function groupEntries(event: string, group: unknown): HookEntry[] {
  if (!isObj(group)) return [];
  const matcher = str(group.matcher);
  const handlers = Array.isArray(group.hooks) ? group.hooks : [group];
  const out: HookEntry[] = [];
  for (const h of handlers) {
    const command = isObj(h) ? str(h.command) : undefined;
    if (command) out.push({ event, ...(matcher ? { matcher } : {}), command });
  }
  return out;
}

/** Every hook command in a hook file's JSON, with its event and matcher, in file order. Pure. */
export function hookEntries(json: string): HookEntry[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  if (!isObj(obj) || !isObj(obj.hooks)) return [];
  const out: HookEntry[] = [];
  for (const [event, groups] of Object.entries(obj.hooks)) {
    if (Array.isArray(groups)) for (const g of groups) out.push(...groupEntries(event, g));
  }
  return out;
}

/** A command as shown: one line, control characters and secrets removed, cut at `MAX_COMMAND`. Pure. */
export function shownCommand(command: string): string {
  // A hook command is untrusted text bound for a terminal: control characters become spaces.
  const printable = [...command].map((ch) => (ch.charCodeAt(0) < 32 || ch === "\u007f" ? " " : ch));
  const oneLine = redactSecrets(printable.join("").replace(/\s+/g, " ").trim());
  return oneLine.length > MAX_COMMAND ? `${oneLine.slice(0, MAX_COMMAND - 1)}…` : oneLine;
}

/** The user-level hook files the user audit reads, from the harness table. */
const HOOK_FILES: readonly HarnessPath[] = pathsReadBy("agent-audit-user", {
  surface: "hooks",
  shape: "file",
});

/** Where each user-level hook file is, given the Codex home and how it is shown. Pure. */
export function userHookFiles(home: string, codex: { dir: string; shown: string }): UserHookFile[] {
  return HOOK_FILES.map((h) => ({
    harness: h.harness,
    abs: h.base === "codex-home" ? join(codex.dir, ...h.parts) : join(home, ...h.parts),
    shown: shownPath(h, codex.shown),
  }));
}

/** One file's inventory rows. Pure. */
export function hookInventoryRows(file: UserHookFile, json: string): SecurityCheckResult[] {
  const seen = new Map<string, number>();
  return hookEntries(json).map((e) => {
    const at = `${e.event}${e.matcher ? ` [${e.matcher}]` : ""}`;
    const n = (seen.get(at) ?? 0) + 1;
    seen.set(at, n);
    const when = e.matcher ? `on ${e.event} for "${e.matcher}"` : `on every ${e.event} event`;
    return {
      category: "exposure",
      name: `user-level ${file.harness} hook ${file.shown} ${at}${n > 1 ? ` #${n}` : ""}`,
      status: "pass",
      detail: `${file.harness} runs \`${shownCommand(e.command)}\` ${when}, in every project on this machine (inventory, not a finding)`,
    };
  });
}

/** An inventory row for every hook in the user-level hook files. */
export function userHookInventoryRows(
  home: string,
  codex: { dir: string; shown: string },
): SecurityCheckResult[] {
  return userHookFiles(home, codex).flatMap((f) => {
    const body = readInstructionFile(f.abs);
    return body === null ? [] : hookInventoryRows(f, body);
  });
}

/**
 * sha256 of the hooks in each user-level hook file that declares any, keyed by how it is shown. Only
 * the hooks are hashed: a theme or model change in `~/.claude/settings.json` is not a hook change.
 */
export function userHookDigests(
  home: string,
  codex: { dir: string; shown: string },
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of userHookFiles(home, codex)) {
    const body = readInstructionFile(f.abs);
    const entries = body === null ? [] : hookEntries(body);
    if (entries.length > 0)
      out[f.shown] = createHash("sha256").update(JSON.stringify(entries)).digest("hex");
  }
  return out;
}
