/**
 * Scan only the new Git history when the last full scan still holds.
 *
 * trufflehog over the whole history of a repository with thousands of commits ran for minutes at
 * 275 % CPU, on every `kit check`, in every session. The commits it had already read did not
 * change. So the result of a full scan is kept per repository (`~/.kit/history-scan/<id>.json`),
 * and the next check reads only the commits after the one that scan ended at:
 *
 *   - nothing new found: the stored row stands, with a note that says which commits were read now
 *     and when the last full scan ran;
 *   - anything new found, or the short scan incomplete: a full scan runs at once.
 *
 * A full scan also runs when there is no stored scan, after 7 days, when `.kit-secretsignore`
 * changed, when the stored commit is no longer an ancestor of `HEAD` (history was rewritten), and
 * with `KIT_HISTORY_SCAN=full`. CI and `KIT_HISTORY_SCAN=off` always scan the whole history and
 * store nothing. A short scan reads the commits reachable from `HEAD`; commits only
 * on other local branches wait for the next full scan, at most 7 days.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";

export const FULL_SCAN_EVERY_MS = 7 * 86_400_000;

export interface HistoryScanState {
  /** The commit `HEAD` was at when the stored scan ran. */
  head: string;
  /** When the last full scan ran (ms since epoch). */
  fullAt: number;
  /** sha256 of `.kit-secretsignore` at that scan, "" when there was none. */
  ignoreHash: string;
  /** The row the last full scan produced. */
  row: SecurityCheckResult;
}

export type HistoryPlan =
  | { mode: "full"; reason: string }
  | { mode: "incremental"; since: string; state: HistoryScanState };

export interface PlanFacts {
  head: string | null;
  ignoreHash: string;
  now: number;
  /** True when `since` is an ancestor of `HEAD`. */
  isAncestor: (since: string) => Promise<boolean>;
  forceFull: boolean;
}

export async function planHistoryScan(
  state: HistoryScanState | null,
  facts: PlanFacts,
): Promise<HistoryPlan> {
  if (facts.forceFull) return { mode: "full", reason: "KIT_HISTORY_SCAN=full" };
  if (facts.head === null) return { mode: "full", reason: "HEAD is unreadable" };
  if (state === null) return { mode: "full", reason: "no earlier full scan" };
  if (facts.now - state.fullAt > FULL_SCAN_EVERY_MS)
    return { mode: "full", reason: "the last full scan is older than 7 days" };
  if (state.ignoreHash !== facts.ignoreHash)
    return { mode: "full", reason: ".kit-secretsignore changed" };
  if (!(await facts.isAncestor(state.head)))
    return { mode: "full", reason: "the history was rewritten since the last scan" };
  return { mode: "incremental", since: state.head, state };
}

/** trufflehog arguments that limit a scan to the commits after `since` on `head`. */
export function incrementalArgs(since: string, head: string): string[] {
  return ["--since-commit", since, "--branch", head];
}

/** The stored row, told that only the new commits were read this time. */
export function rowFromIncremental(state: HistoryScanState, head: string): SecurityCheckResult {
  const short = (sha: string) => sha.slice(0, 12);
  const when = new Date(state.fullAt).toISOString().slice(0, 10);
  const scope =
    state.head === head
      ? `no new commits since the full scan of ${when}`
      : `commits ${short(state.head)}..${short(head)} scanned now with no new finding; the rest is from the full scan of ${when}`;
  return {
    ...state.row,
    detail: `${state.row.detail} (${scope}; KIT_HISTORY_SCAN=full scans all)`,
  };
}

export function ignoreFileHash(text: string | null): string {
  return text === null ? "" : createHash("sha256").update(text).digest("hex");
}

export function historyStatePath(
  root: string,
  home: string = homedir(),
  env: Record<string, string | undefined> = process.env,
): string {
  let real = root;
  try {
    real = realpathSync(root);
  } catch {
    /* the path as given */
  }
  const id = createHash("sha256").update(real).digest("hex").slice(0, 24);
  return join(env.KIT_AUDIT_ANCHOR_DIR ?? join(home, ".kit"), "history-scan", `${id}.json`);
}

export function readHistoryState(path: string): HistoryScanState | null {
  try {
    const s = JSON.parse(readFileSync(path, "utf-8")) as Partial<HistoryScanState>;
    if (
      typeof s.head !== "string" ||
      !/^[a-f0-9]{40,64}$/.test(s.head) ||
      typeof s.fullAt !== "number" ||
      typeof s.ignoreHash !== "string" ||
      typeof s.row?.name !== "string"
    )
      return null;
    return s as HistoryScanState;
  } catch {
    return null;
  }
}

export function writeHistoryState(path: string, state: HistoryScanState): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(state) + "\n", { mode: 0o600 });
  } catch {
    /* a state kit cannot write means the next check scans everything again */
  }
}

export interface HistoryScanDeps {
  now: () => number;
  head: () => Promise<string | null>;
  isAncestor: (since: string) => Promise<boolean>;
  read: () => HistoryScanState | null;
  write: (state: HistoryScanState) => void;
  forceFull: boolean;
}

async function realDeps(root: string): Promise<HistoryScanDeps> {
  const { execFileNoThrow } = await import("./utils/execFileNoThrow.js");
  const git = (args: string[]) => execFileNoThrow("git", args, { timeout: 10_000, cwd: root });
  const path = historyStatePath(root);
  // CI scans everything, every run; the test runner sets KIT_HISTORY_SCAN=off.
  const off = Boolean(process.env.CI) || process.env.KIT_HISTORY_SCAN === "off";
  return {
    now: () => Date.now(),
    head: async () => {
      const r = await git(["rev-parse", "HEAD"]);
      const sha = r.stdout.trim();
      return r.ok && /^[a-f0-9]{40,64}$/.test(sha) ? sha : null;
    },
    isAncestor: async (since) =>
      (await git(["merge-base", "--is-ancestor", since, "HEAD"])).exitCode === 0,
    read: () => (off ? null : readHistoryState(path)),
    write: (state) => (off ? undefined : writeHistoryState(path, state)),
    forceFull: process.env.KIT_HISTORY_SCAN === "full",
  };
}

/**
 * The history row: a short scan of the new commits when the stored full scan still holds, else a
 * full scan, which is stored for the next check. `scan` runs trufflehog with extra arguments and
 * says whether it found nothing at all.
 */
export async function scanHistoryReusing(
  root: string,
  ignoreText: string | null,
  scan: (extra: string[]) => Promise<{ row: SecurityCheckResult; clean: boolean }>,
  deps?: HistoryScanDeps,
): Promise<SecurityCheckResult> {
  const d = deps ?? (await realDeps(root));
  const head = await d.head();
  const ignoreHash = ignoreFileHash(ignoreText);
  const plan = await planHistoryScan(d.read(), {
    head,
    ignoreHash,
    now: d.now(),
    isAncestor: d.isAncestor,
    forceFull: d.forceFull,
  });
  if (plan.mode === "incremental" && head !== null) {
    if (plan.since === head) return rowFromIncremental(plan.state, head);
    const short = await scan(incrementalArgs(plan.since, head));
    if (short.clean) {
      d.write({ ...plan.state, head });
      return rowFromIncremental(plan.state, head);
    }
  }
  const full = await scan([]);
  if (head !== null) d.write({ head, fullAt: d.now(), ignoreHash, row: full.row });
  return full.row;
}
