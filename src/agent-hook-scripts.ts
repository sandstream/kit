/**
 * The script files a Claude `settings.json` hook runs.
 *
 * The 2026 npm worms (SAP CAP, TanStack, AntV, ChainDrop) persisted with a `SessionStart` hook in
 * `.claude/settings.json` whose command was `node .claude/setup.mjs`: the command string itself
 * has no malware shape, the payload is in the file. `auditSettingsCommands` read only the string,
 * so the shape passed (kit-research `supply-chain-2026-fundamentals-vs-kit`).
 *
 * This reads each project-relative script a hook command names and runs the same malware
 * patterns on its content. A hook that runs a project file is also reported as a warning even
 * when the file looks clean: the harness executes it on its own, outside every tool-call gate,
 * from a file any dependency's install script or an agent's own edit can write. That used to be
 * reported for `SessionStart` only; the same script on `Stop`, `PostToolUse`, `UserPromptSubmit`,
 * `PreCompact` or `PreToolUse` gave "no issues" (kit-research `agent-platform-2027-vs-kit`), and
 * a `PreToolUse` hook runs more often than a `SessionStart` one. One row per event and file.
 *
 * A script over the 1 MB read limit is still reported, as not read. The AI Hulud worm's hook ran a
 * 6.9-7.5 MB `.github/setup.js`; the unread file dropped the row and the audit said "no issues"
 * (kit-research `ai-hulud-agent-config-worm-vs-kit`).
 */
import { lstatSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { auditedHookContent } from "./agent-audit.js";
import { agentAuditEvidence } from "./agent-audit-findings.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const SCRIPT = /\.(m?js|cjs|ts|mts|sh|bash|zsh|py|rb|ps1)$/i;
const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
const URL_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const MAX_HOOK_SCRIPT_BYTES = 1_000_000;

function stripToken(raw: string): string {
  const withoutTail = raw.replace(/[;|&)]+$/, "");
  const withoutAssign = withoutTail.replace(ENV_ASSIGN, "");
  return withoutAssign.replace(/^["']|["']$/g, "").replace(/^\$\{?CLAUDE_PROJECT_DIR\}?[\\/]/, "");
}

function isProjectFile(root: string, candidate: string): boolean {
  if (!/[\\/]/.test(candidate)) return false;
  const full = resolve(root, candidate);
  const rel = relative(root, full);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return false;
  try {
    return lstatSync(full).isFile();
  } catch {
    return false;
  }
}

/** The commands of one hook group: nested `hooks[]` (Claude Code, Codex, Gemini CLI) or a flat entry (Cursor). */
function groupCommands(group: unknown): string[] {
  const nested = (group as { hooks?: unknown } | null)?.hooks;
  const entries = Array.isArray(nested) ? nested : [group];
  return entries
    .map((h) => (h as { command?: unknown } | null)?.command)
    .filter((cmd): cmd is string => typeof cmd === "string" && cmd.length > 0);
}

/**
 * `[event, command]` for every hook command in a settings JSON text. Claude Code, Codex and Gemini
 * CLI nest commands under `hooks.<Event>[].hooks[]`; Cursor's `.cursor/hooks.json` lists them flat
 * under `hooks.<event>[]`. Both shapes are read. Factory Droid's standalone `hooks.json` has no
 * `hooks` wrapper: it is keyed directly by event name (docs.factory.com/reference/hooks-reference.md,
 * "Structure"), so top-level PascalCase keys holding a list are read as events too.
 */
export function hookCommands(json: string): Array<[string, string]> {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
  const out: Array<[string, string]> = [];
  const read = (map: Record<string, unknown>, isEvent: (key: string) => boolean) => {
    for (const [event, groups] of Object.entries(map)) {
      if (!isEvent(event) || !Array.isArray(groups)) continue;
      for (const g of groups) for (const cmd of groupCommands(g)) out.push([event, cmd]);
    }
  };
  const hooks = (obj as { hooks?: unknown }).hooks;
  if (hooks && typeof hooks === "object" && !Array.isArray(hooks)) {
    read(hooks as Record<string, unknown>, () => true);
  }
  read(obj as Record<string, unknown>, (key) => /^[A-Z][A-Za-z]+$/.test(key));
  return out;
}

/**
 * Project-relative script or executable paths a command names (`$CLAUDE_PROJECT_DIR/` and
 * `VAR="..."` assignments count as relative). When `root` is supplied, extensionless
 * project-relative paths that exist as regular files inside `root` (such as `.venv/bin/tool`)
 * are included alongside known script extensions.
 */
export function scriptPaths(command: string, root?: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of command.split(/\s+/)) {
    const w = stripToken(raw);
    if (!w || w.startsWith("-") || isAbsolute(w) || URL_SCHEME.test(w)) continue;
    if (!SCRIPT.test(w) && !(root !== undefined && isProjectFile(root, w))) continue;
    if (seen.has(w)) continue;
    seen.add(w);
    out.push(w);
  }
  return out;
}

type ScriptProblem = "outside" | "unavailable";
type ScriptRead =
  { file: string; body: string } | { file: string; tooLargeBytes: number } | ScriptProblem | null;

function outsideRoot(root: string, path: string): boolean {
  const subpath = relative(root, path);
  return subpath === ".." || subpath.startsWith(".." + sep) || isAbsolute(subpath);
}

function tooLargeScript(root: string, path: string, target: string): ScriptRead {
  try {
    const st = statSync(target);
    if (!st.isFile() || realpathSync(path) !== target) return "unavailable";
    return { file: relative(root, path), tooLargeBytes: st.size };
  } catch {
    return "unavailable";
  }
}

function readProjectHookScript(root: string, rel: string): ScriptRead {
  const path = resolve(root, rel);
  if (outsideRoot(root, path)) return "outside";
  if (/^[/\\]|[:\p{Cc}]/u.test(rel) || rel.split(/[\\/]/).includes("..")) return "unavailable";
  let target: string;
  try {
    target = realpathSync(path);
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? null : "unavailable";
  }
  if (outsideRoot(root, target)) return "outside";
  try {
    const bytes = readRegularFileBytesIfPresent(target, MAX_HOOK_SCRIPT_BYTES);
    if (bytes === null) return null;
    if (realpathSync(path) !== target) return "unavailable";
    return { file: relative(root, path), body: bytes.toString("utf8") };
  } catch (error) {
    if (error instanceof Error && error.message === "is too large to read") {
      return tooLargeScript(root, path, target);
    }
    return "unavailable";
  }
}

function blockedHookScript(shown: string, outcome: ScriptProblem): SecurityCheckResult {
  const name = outcome === "outside" ? "hook file outside project" : "hook file unavailable";
  return {
    category: "exposure",
    name: name + " (" + shown + ")",
    status: "fail",
    severity: "high",
    didNotRun: true,
    scanIncomplete: true,
    evidenceStatus: "unavailable",
    detail: "Could not verify a script declared in " + shown + ".",
    suggestion: "Check that the hook names a readable script inside the project.",
  };
}

/** The warn row for a hook that runs a project file, once per event and file; null when shown. */
function projectFileRow(
  seen: Set<string>,
  target: { event: string; rel: string; file: string; shown: string; note: string },
): SecurityCheckResult | null {
  const { event, rel, file, shown, note } = target;
  if (seen.has(`${event}\n${rel}`)) return null;
  seen.add(`${event}\n${rel}`);
  const when = event === "SessionStart" ? "on every agent start" : `on every ${event} event`;
  return {
    category: "exposure",
    name: `${event} hook runs a project file (${rel})`,
    status: "warn",
    severity: "low",
    detail: `${shown} runs ${rel} ${when}; ${note}`,
    suggestion: `confirm ${rel} is yours and reviewed, or run a command instead of a repo file`,
    ...agentAuditEvidence(file, "low", "agent-hook-runs-project-file"),
  };
}

function hookScriptRow(
  event: string,
  rel: string,
  base: string,
  shown: string,
  seen: Set<string>,
): SecurityCheckResult | null {
  const read = readProjectHookScript(base, rel);
  if (read === null) return null;
  if (typeof read === "string") {
    if (seen.has(read)) return null;
    seen.add(read);
    return blockedHookScript(shown, read);
  }
  if ("tooLargeBytes" in read) {
    const mb = (read.tooLargeBytes / 1_000_000).toFixed(1);
    const note = `not read: ${mb} MB, over kit's 1 MB read limit, so its content is unchecked; a large script run by a hook is itself worth a look`;
    return projectFileRow(seen, { event, rel, file: read.file, shown, note });
  }
  const { reasons, lines } = auditedHookContent(read.body);
  if (reasons.length > 0) {
    return {
      category: "exposure",
      name: `malware-shaped hook script ${rel} (${shown} hooks.${event})`,
      status: "fail",
      severity: "high",
      detail: `${rel}, run by a ${event} hook in ${shown}, ${reasons.join("; ")}`,
      suggestion: `remove the hook from ${shown} and inspect ${rel}; it runs automatically`,
      ...agentAuditEvidence(read.file, "high", "agent-hook-content-shape", lines),
    };
  }
  return projectFileRow(seen, {
    event,
    rel,
    file: read.file,
    shown,
    note: "no known malware shape in it, but any install script or agent edit can rewrite it",
  });
}

/** Rows for the scripts the hooks in `json` (found at `shown`) run, resolved under `root`. */
export function hookScriptRows(json: string, root: string, shown: string): SecurityCheckResult[] {
  const hooks = hookCommands(json);
  if (hooks.length === 0) return [];
  let base: string;
  try {
    base = realpathSync(root);
  } catch {
    return [blockedHookScript(shown, "unavailable")];
  }
  const rows: SecurityCheckResult[] = [];
  const seen = new Set<string>();
  for (const [event, command] of hooks) {
    for (const rel of scriptPaths(command, base)) {
      const row = hookScriptRow(event, rel, base, shown, seen);
      if (row) rows.push(row);
    }
  }
  return rows;
}
