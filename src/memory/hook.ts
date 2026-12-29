/**
 * kit memory — shared Claude Code / Codex lifecycle-hook entry points.
 *
 *  - UserPromptSubmit → a short reminder that searchable memory exists. The agent
 *    pulls on demand (`kit memory search`) instead of pre-loading everything.
 *  - SessionEnd → index the just-ended session into the store (incremental sync).
 *
 * Hooks are fail-open and never block a prompt or break a session. SessionStart
 * surfaces degraded recovery explicitly. Deterministic, zero model calls.
 */
import { basename, join, resolve } from "node:path";
import { existsSync, statSync, writeFileSync, appendFileSync, rmSync, readFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { openMemoryDb, getStats, recentMessages, getMemoryDir, ensureMemoryDir } from "./db.js";
import { indexClaudeTranscripts, indexAllHarnesses } from "./parser.js";
import { indexCodexSessions } from "./codex.js";
import { palList } from "./pal.js";
import { resolveDeviceIdentity } from "./device.js";
import type { PendingAction } from "./pal.js";
import {
  activeShared,
  agingReport,
  recallSafeShared,
  readShared,
  provenanceRank,
  formatAge,
  type SharedEntry,
} from "./shared.js";
import { originMark } from "./share-origin.js";
import { clustersForPaths, decisionsForPaths, changedPaths, readClusters } from "./clusters.js";
import { getCurrentProjectRoot } from "./project.js";
import { readCachedUpdateSync, getKitVersionSync } from "../update-check.js";
import { safeCell, actionLabel, recoveredMessageLines, STORED_DATA_NOTICE } from "./hook-recall.js";
import { briefAccount, countRecallable, writeReceipt } from "./recall-receipts.js";
import type { SearchHit } from "./types.js";

function taskConflictNotice(actions: PendingAction[]): string {
  const count = actions.filter((action) => action.state_conflict === 1).length;
  return count
    ? `memory task conflicts: ${count} pending action(s) have unresolved alternatives. Run \`kit memory pal list --conflicts\`, inspect with \`kit memory pal show <id> --history\`, and resolve the observed frontier before continuing.`
    : "";
}

function taskClaimNotice(actions: PendingAction[]): string {
  const count = actions.filter(
    (action) => action.status === "claimed" && action.state_conflict !== 1,
  ).length;
  return count
    ? `memory claimed tasks: ${count} pending action(s) already have a claim. Inspect with \`kit memory pal list --status claimed\` and \`kit memory pal show <id> --history\`; resume with the matching owner and receipt or explicitly take over before continuing.`
    : "";
}

/**
 * A one-line, actionable stale-kit notice for Claude Code context, or "". Reads
 * the update cache only (no network) so it is safe on the every-prompt hook. The
 * point: surface "kit needs updating" where the user actually works (Claude Code),
 * not only in a terminal banner they rarely see.
 */
function staleKitNotice(): string {
  try {
    const u = readCachedUpdateSync(getKitVersionSync());
    if (!u) return "";
    return `kit is out of date: ${u.current} → ${u.latest}. Update with \`kit upgrade --self\` (triages the package first, installs only on a triage PASS).`;
  } catch {
    return ""; // fail-open
  }
}

/** Reminder injected before every prompt. Empty string on any error (fail-open). */
export function userPromptSubmitReminder(): string {
  try {
    const db = openMemoryDb();
    const s = getStats(db);
    // Only surface THIS project's open items (plus globally-scoped) — no cross-project noise.
    const openItems = palList(db, { scope: getCurrentProjectRoot() });
    db.close();
    let pending = "";
    if (openItems.length > 0) {
      const shown = openItems.slice(0, 3);
      const titles = shown.map(actionLabel).join("; ");
      const more = openItems.length > shown.length ? " …" : "";
      pending = ` ${openItems.length} open action item(s) blocked on you: ${titles}${more}.`;
    }
    const stale = staleKitNotice();
    const conflicts = taskConflictNotice(openItems);
    // Deterministic PUSH (gap #3): if the working-tree changes fall into an area
    // that has active decisions, surface them — touch area X ⇒ see X's decisions,
    // not a query lottery. Bounded + fail-open (no clusters.json ⇒ nothing).
    const push = touchedDecisionsNotice();
    const aging = touchedAgingNotice();
    return (
      (stale ? `${stale}\n` : "") +
      (conflicts ? `${conflicts}\n` : "") +
      `You have local conversation memory: ${s.messages} messages indexed. ` +
      "Before answering anything project-specific, run `kit memory search <terms>` " +
      `to retrieve what was actually said instead of reconstructing it.${pending}` +
      (push ? `\n${push}` : "") +
      (aging ? `\n${aging}` : "")
    );
  } catch {
    return ""; // fail-open: never block a prompt
  }
}

/**
 * One-line notice of the active shared decisions for the area(s) whose files are
 * currently changed in the working tree — the deterministic push-surfacing
 * guardrail. "" when there's no cluster map, no changes, or no active decisions.
 * Bounded (≤2 areas, ≤2 decisions each) so it never floods the prompt. Fail-open.
 */
function touchedDecisionsNotice(root: string = getCurrentProjectRoot()): string {
  try {
    const groups = decisionsForPaths(root, changedPaths(root));
    if (!groups.length) return "";
    const parts = groups.slice(0, 2).map((g) => {
      const titles = g.decisions
        .slice(0, 2)
        .map((d) => `[${d.kind}] ${safeCell(d.title)}${originMark(d)}`)
        .join("; ");
      return `${g.area}: ${titles}`;
    });
    return `Active decisions for the area(s) you're touching — ${parts.join(" · ")}. (kit memory context for the full set.)`;
  } catch {
    return "";
  }
}

/**
 * One-line review notice for aged machine-origin shared entries in the area(s)
 * touched by the supplied paths. Operator/legacy entries never age; stale/aging
 * classification is a review prompt only, never an auto-delete. Bounded and
 * deterministic so it is safe for every-prompt hooks.
 */
export function agingNoticeForPaths(root: string, paths: string[], now: Date = new Date()): string {
  try {
    const areas = new Set(clustersForPaths(readClusters(root), paths));
    if (areas.size === 0) return "";
    const report = agingReport(readShared(root), now);
    const stale = report.stale.filter((e) => areas.has(e.area));
    const aging = report.aging.filter((e) => areas.has(e.area));
    if (stale.length + aging.length === 0) return "";
    const affected = [...new Set([...stale, ...aging].map((e) => e.area))].sort();
    const shown = affected.slice(0, 2).join(", ");
    const more = affected.length > 2 ? " …" : "";
    const firstArea = affected[0] ?? "area";
    return (
      `Shared memory aging for touched area(s): ${stale.length} stale, ${aging.length} aging ` +
      `derived/inferred entr${stale.length + aging.length === 1 ? "y" : "ies"} in ${shown}${more}. ` +
      `Review with \`kit memory area ${firstArea} --stale\` before relying on them.`
    );
  } catch {
    return "";
  }
}

function touchedAgingNotice(
  root: string = getCurrentProjectRoot(),
  now: Date = new Date(),
): string {
  try {
    return agingNoticeForPaths(root, changedPaths(root), now);
  } catch {
    return "";
  }
}

/**
 * The most recent ACTIVE durable shared decisions for a project, newest first.
 * "Durable" = the curated kinds worth re-surfacing on resume (decision /
 * convention / security / status); notes/how-built are excluded as lower-signal.
 * Superseded/reversed entries are filtered out (activeShared) — a resumed session
 * sees the current HEAD of the decision tree, not a graveyard. Fail-open:
 * activeShared returns [] on a missing/broken store. Deterministic, no model.
 */
export function recentDecisions(root: string, limit: number): SharedEntry[] {
  // `abandoned` is included: resurfacing "we tried X here and dropped it, because Y" before
  // someone re-tries it is among the highest-value recall. `idea`/`note`/`how-built` stay
  // excluded as lower-signal for auto-injection.
  const DURABLE = new Set<SharedEntry["kind"]>([
    "decision",
    "convention",
    "security",
    "status",
    "abandoned",
  ]);
  try {
    const durable = activeShared(root).filter((e) => DURABLE.has(e.kind));
    // Verify signatures before auto-injecting: drop tampered entries (and, under a
    // `.kit-policy.signers` anchor, anything not org-trusted) so a poisoned/forged team
    // entry is never replayed as a trusted "Curated team decision". (R4/#77)
    // Order: operator-stated before kit-derived (provenanceRank), then newest-first — a
    // human's explicit decision outranks a pattern kit merely inferred.
    return recallSafeShared(root, durable)
      .sort(
        (a, b) => provenanceRank(a) - provenanceRank(b) || (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0),
      )
      .slice(0, limit);
  } catch {
    return [];
  }
}

/**
 * Read and CONSUME the detached-worker log (`~/.kit/session-end.log`). The
 * SessionEnd / mid-session workers run detached with stdio ignored, so their ONLY
 * failure channel is this file (see {@link logSessionEndEvent}) — but nothing read
 * it, so `logSessionEndEvent`'s promise to surface a failure "on the next
 * SessionStart" went unkept and a failed capture stayed invisible (the store looked
 * captured but recorded nothing). This reads the last few lines and DELETES the file
 * so each event surfaces exactly once. Fail-open: [] on any error.
 */
export function consumeSessionEndLog(max = 5): string[] {
  try {
    const path = join(getMemoryDir(), "session-end.log");
    if (!existsSync(path)) return [];
    const lines = readFileSync(path, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    try {
      rmSync(path, { force: true });
    } catch {
      /* best-effort: worst case the same lines surface again next start */
    }
    return lines.slice(-max);
  } catch {
    return [];
  }
}

/**
 * SessionStart recovery — re-inject "where you left off" for THIS project after a
 * resume/compact, so the agent regains continuity instead of starting blank. Pulls
 * the most recent messages + unfinished action items from the store. Fail-open with a
 * visible warning on failure; the shared tier remains independent of the store.
 */
function readPrivateRecovery(root: string, limit: number) {
  let recent: SearchHit[] = [];
  let openItems: PendingAction[] = [];
  let messages = { recallable: 0, quarantined: 0 };
  try {
    const db = openMemoryDb();
    try {
      messages = countRecallable(db, root);
      recent = recentMessages(db, { projectPath: root, limit });
      openItems = palList(db, { scope: root });
      const claimed = palList(db, { scope: root, status: "claimed", readOnly: true });
      openItems = [
        ...new Map([...openItems, ...claimed].map((action) => [action.id, action])).values(),
      ];
    } finally {
      db.close();
    }
    return { recent, openItems, messages };
  } catch {
    return {
      recent,
      openItems,
      messages,
      warning:
        "memory recovery unavailable: private history or pending work could not be read; continuity is incomplete. Run `kit memory stats` for diagnostics.",
    };
  }
}

function recoveryDataLines(
  root: string,
  recent: SearchHit[],
  openItems: PendingAction[],
  allDecisions: SharedEntry[],
  messages: { recallable: number; quarantined: number },
): string[] {
  const decisions = allDecisions.slice(0, 3);
  if (!recent.length && !openItems.length && !decisions.length) return [];
  const lines = [
    `Picking up in ${safeCell(basename(root))} — ${STORED_DATA_NOTICE} (newest first):`,
    ...recoveredMessageLines(recent),
  ];
  if (decisions.length > 0) {
    lines.push("Curated team decisions (shared memory, active):");
    for (const d of decisions) {
      const age = formatAge(d.ts);
      const ageLabel = age ? " (" + age + ")" : "";
      lines.push(
        `  · [${safeCell(d.kind)}] ${safeCell(d.area)}: ${safeCell(d.title)}${originMark(d)}${ageLabel}`,
      );
    }
  }
  const claimed = openItems.filter(
    (action) => action.status === "claimed" && action.state_conflict !== 1,
  );
  const open = openItems.filter(
    (action) => action.status !== "claimed" || action.state_conflict === 1,
  );
  for (const [label, items] of [
    ["Open action items blocked on you", open],
    ["Claimed action items", claimed],
  ] as const) {
    if (!items.length) continue;
    const titles = items.slice(0, 3).map(actionLabel).join("; ");
    lines.push(`${label}: ${titles}${items.length > 3 ? " …" : ""}.`);
  }
  const shownItems = Math.min(3, open.length) + Math.min(3, claimed.length);
  const kinds: [string, number, number][] = [
    ["messages", recent.length, messages.recallable],
    ["decisions", decisions.length, allDecisions.length],
    ["action items", shownItems, openItems.length],
  ];
  lines.push(briefAccount(kinds, lines.join("\n").length));
  lines.push("Run `kit memory search <terms>` to pull more of what was actually said.");
  return lines;
}

/** Keep trusted notices separate from recalled data, even after rendering context. */
export function recoverSessionStart(
  opts: { limit?: number; root?: string; session?: string } = {},
): {
  context: string;
  notices: string[];
} {
  const lines: string[] = [];
  const notices: string[] = [];
  const warn = (message: string) => {
    lines.push(message);
    notices.push(`kit ${message}`);
  };
  try {
    if (resolveDeviceIdentity().source === "fallback") {
      warn(
        "memory identity degraded: persistent device identity unavailable; host fallback is active and device-scoped tasks may be hidden. Inspect the local device-id file and storage permissions before changing identity; use `kit memory pal list --all` to inspect other origins.",
      );
    }
    const root = opts.root ?? getCurrentProjectRoot();
    const { recent, openItems, messages, warning } = readPrivateRecovery(root, opts.limit ?? 6);
    if (warning) warn(warning);
    const conflicts = taskConflictNotice(openItems);
    if (conflicts) warn(conflicts);
    const claims = taskClaimNotice(openItems);
    if (claims) warn(claims);
    // Shared decisions do not depend on successful private-store recovery.
    const decisions = recentDecisions(root, Infinity);
    const stale = staleKitNotice();
    const workerLog = consumeSessionEndLog();
    if (stale) {
      lines.push(stale);
      notices.push(stale);
    }
    if (workerLog.length) {
      lines.push(
        "⚠ kit background capture reported problems since your last session (recent turns may be unsearchable — run `kit memory index`):",
      );
      notices.push("kit background capture reported problems; run `kit memory index`.");
      for (const l of workerLog) lines.push(`  · ${safeCell(l)}`);
    }
    lines.push(...recoveryDataLines(root, recent, openItems, decisions, messages));
    const { recallable, quarantined } = messages;
    const leftOut = { limit: recallable - recent.length, quarantined };
    if (recent.length)
      writeReceipt("session-start", recent, leftOut, { project: root, session: opts.session });
  } catch {
    warn(
      "memory recovery unavailable: session context could not be recovered; run `kit memory stats` for diagnostics.",
    );
  }
  return { context: lines.join("\n"), notices };
}

export function sessionStartRecovery(opts: { limit?: number; root?: string } = {}): string {
  return recoverSessionStart(opts).context;
}

export interface SessionStartSignals {
  statusline?: string;
  pullNote?: string;
  notices?: readonly string[];
}

/** User-visible summary from trusted producers only, never parsed from recalled context. */
export function sessionStartSystemMessage(signals: SessionStartSignals): string {
  const messages = [...(signals.notices ?? [])];
  const actions = signals.statusline?.match(/\bactions:(\d+)\b/);
  if (actions && Number(actions[1]) > 0) {
    messages.push(`kit has ${actions[1]} open action item(s).`);
  }
  if (signals.pullNote && /^memory pull (?:needs attention|skipped):/.test(signals.pullNote)) {
    messages.unshift(`kit ${signals.pullNote}`);
  }
  return messages.join("\n");
}

/** Structured Claude Code hook payload: context for Claude, systemMessage for the user. */
export function claudeSessionStartPayload(
  additionalContext: string,
  signals: SessionStartSignals = {},
): string {
  const payload: {
    systemMessage?: string;
    hookSpecificOutput: { hookEventName: "SessionStart"; additionalContext: string };
  } = {
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext,
    },
  };
  const systemMessage = sessionStartSystemMessage(signals);
  if (systemMessage) payload.systemMessage = systemMessage;
  return JSON.stringify(payload);
}

/**
 * The just-ended hook harness is indexed directly (cheap + incremental).
 * Harnesses without lifecycle hooks (cursor/gemini/cline/amazon-q/opencode…)
 * would otherwise only get indexed on a manual `kit memory index`. To pick them
 * up automatically WITHOUT walking every transcript tree on each
 * session end, we sweep all harnesses at most once per interval, debounced by a
 * marker file's mtime. Keeps SessionEnd cheap on the common path.
 */
const HARNESS_SWEEP_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6h

function harnessSweepMarker(): string {
  return join(getMemoryDir(), ".harness-sweep");
}

/** True if the periodic all-harness sweep is due (marker missing or older than the interval). */
export function dueForHarnessSweep(now: number = Date.now()): boolean {
  try {
    const marker = harnessSweepMarker();
    if (!existsSync(marker)) return true;
    return now - statSync(marker).mtimeMs >= HARNESS_SWEEP_INTERVAL_MS;
  } catch {
    return false; // can't tell → don't add the sweep's latency
  }
}

function markHarnessSwept(): void {
  try {
    ensureMemoryDir();
    writeFileSync(harnessSweepMarker(), new Date().toISOString(), { mode: 0o600 });
  } catch {
    /* best-effort: a missed marker just means we sweep again next time */
  }
}

/**
 * Mid-session recall freshness. SessionEnd indexes the session when it ends, but
 * a long session — or one whose (ephemeral / remote) container is reclaimed before
 * a clean SessionEnd ever fires — would leave its recent turns unsearchable. So on
 * every prompt we cheaply check a debounce marker and, at most once per interval,
 * kick a DETACHED `kit memory index` so recall stays fresh WITHOUT adding latency
 * to the prompt (a full index parse is seconds; we never block on it). Shorter
 * interval than the harness sweep because it tracks the live session.
 */
const MID_SESSION_INDEX_INTERVAL_MS = 10 * 60 * 1000; // 10 min

function midSessionIndexMarker(): string {
  return join(getMemoryDir(), ".mid-session-index");
}

/**
 * Durable, best-effort log for the DETACHED session-end / mid-session workers.
 * Their stderr is /dev/null (stdio:"ignore"), so a failure or skip there is
 * otherwise INVISIBLE — the user believes the capture/push ran. We persist it to
 * ~/.kit/session-end.log and surface it on the next SessionStart. Never throws.
 */
export function logSessionEndEvent(line: string): void {
  try {
    appendFileSync(
      join(getMemoryDir(), "session-end.log"),
      `${new Date().toISOString()}  ${line}\n`,
    );
  } catch {
    /* best-effort — the log itself must never break a hook */
  }
}

/** True if a mid-session index is due (marker missing or older than the interval). */
export function dueForMidSessionIndex(now: number = Date.now()): boolean {
  try {
    const marker = midSessionIndexMarker();
    if (!existsSync(marker)) return true;
    return now - statSync(marker).mtimeMs >= MID_SESSION_INDEX_INTERVAL_MS;
  } catch {
    return false; // can't tell → don't add work
  }
}

function markMidSessionIndexed(): void {
  try {
    ensureMemoryDir();
    writeFileSync(midSessionIndexMarker(), new Date().toISOString(), { mode: 0o600 });
  } catch {
    /* best-effort: a missed marker just means we index again next time */
  }
}

/**
 * If due, stamp the debounce marker and launch a DETACHED `kit memory index`
 * (fire-and-forget, stdio ignored, unref'd) so the live session's recent turns
 * become searchable without waiting for SessionEnd. Stamps BEFORE spawning so
 * concurrent prompts don't stampede. Fail-open: any error is swallowed so a
 * prompt is never blocked. Returns true iff it launched an index.
 */
export function maybeStartMidSessionIndex(): boolean {
  try {
    if (!dueForMidSessionIndex()) return false;
    markMidSessionIndexed(); // stamp first → debounce holds even if the spawn races
    const entry = process.argv[1];
    if (!entry) return false;
    const child = spawn(process.execPath, [resolve(entry), "memory", "index"], {
      detached: true,
      stdio: "ignore",
    });
    // An async spawn failure (ENOENT/EAGAIN) must NOT leave the debounce marker
    // stamped — that would silently mute indexing for the whole interval. Roll it
    // back and log (stderr is /dev/null for the detached child).
    child.on("error", (e) => {
      try {
        rmSync(midSessionIndexMarker(), { force: true });
      } catch {
        /* ignore */
      }
      logSessionEndEvent(`mid-session index spawn failed: ${e.message}`);
    });
    child.unref();
    return true;
  } catch (e) {
    try {
      rmSync(midSessionIndexMarker(), { force: true });
    } catch {
      /* ignore */
    }
    logSessionEndEvent(`mid-session index spawn threw: ${(e as Error).message}`);
    return false; // fail-open: never block a prompt
  }
}

/**
 * Run the SessionEnd capture in a DETACHED background process so the exit hook
 * returns instantly. The foreground SessionEnd hook is on a short leash — Claude
 * Code cancels it if it doesn't finish promptly ("Hook cancelled") — but the
 * capture can be slow (the periodic all-harness sweep) or do network I/O (the
 * opt-in memory push). So, exactly like {@link maybeStartMidSessionIndex}, we
 * fire-and-forget a `kit memory hook session-end-run` worker (stdio ignored,
 * unref'd) that does the real work where blocking is harmless. Returns true iff
 * it launched the worker; on failure it falls back to an inline index so a
 * session is never lost. The just-ended transcript is already on disk, so the
 * detached worker captures it the same as a synchronous run would.
 */
export type HookHarness = "claude-code" | "codex";

export function startDetachedSessionEnd(harness: HookHarness = "claude-code"): boolean {
  try {
    const entry = process.argv[1];
    if (!entry) {
      runSessionEndIndex(harness); // no entry path to re-exec → at least index inline
      return false;
    }
    const workerEvent = harness === "codex" ? "session-end-run-codex" : "session-end-run";
    const child = spawn(process.execPath, [resolve(entry), "memory", "hook", workerEvent], {
      detached: true,
      stdio: "ignore",
    });
    child.unref();
    return true;
  } catch {
    try {
      runSessionEndIndex(harness); // fail-safe: capture inline rather than not at all
    } catch {
      /* fail-open: a SessionEnd hook must never throw */
    }
    return false;
  }
}

/** Index the just-ended session. Returns count of newly indexed messages (fail-open). */
export function runSessionEndIndex(harness: HookHarness = "claude-code"): { messages: number } {
  try {
    const db = openMemoryDb();
    let messages: number;
    if (dueForHarnessSweep()) {
      // includes claude-code, so no separate Claude pass needed
      const all = indexAllHarnesses(db);
      messages = Object.values(all).reduce((sum, r) => sum + r.messages, 0);
      markHarnessSwept();
    } else {
      messages =
        harness === "codex" ? indexCodexSessions(db).messages : indexClaudeTranscripts(db).messages;
    }
    db.close();
    return { messages };
  } catch (e) {
    // The detached SessionEnd worker's stderr is /dev/null, so a bare return here
    // would make an index failure completely invisible. Persist it (surfaced on the
    // next SessionStart) — still fail-open (a SessionEnd hook must never throw).
    logSessionEndEvent(`session-end index FAILED: ${(e as Error).message}`);
    return { messages: 0 };
  }
}
