/**
 * The age and availability of the last recorded `kit watch` result.
 *
 * `kit watch` ranks open security PRs and Dependabot alerts once a day from a scheduler entry
 * (launchd, cron or a workflow) and caches the result in `.kit/watch.json`. When the scheduled run
 * stops (a moved node binary, a deleted plist, a workflow nobody re-enabled), nothing announced it:
 * only Claude Code's status line showed `sec-prs:stale`, with no age, and `kit check` had no row.
 * A Codex user, or a person reading `kit check`, never saw it (kit-research
 * `patching-what-you-build-vs-kit`: a Plex server whose automatic updates failed unnoticed).
 *
 * Rows:
 *   - the cache is fresh (younger than 48 hours): pass, with its age;
 *   - the cache is older: warn, with the age and the command that runs the watch now;
 *   - no cache, but a launchd entry or the `kit-watch` workflow exists for this project: warn,
 *     scheduler file observed and run state unknown;
 *   - no cache and no entry kit can see: no row (the watch is opt-in). A cron entry cannot be seen:
 *     kit prints the line and never edits a crontab.
 */
import { lstatSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { locateJsonObjectPropertyLines } from "./json-property-lines.js";
import {
  reportedFindingLabels,
  reportedPositionOrLabels,
  type SourceEvidence,
} from "./reported-source-evidence.js";
import {
  readWatchCacheSnapshot,
  WATCH_CACHE_FILE,
  WATCH_STALE_MS,
  watchCacheAgeMs,
  watchLaunchdLabel,
} from "./watch.js";

const NAME = "security watch freshness";
const HOUR = 3_600_000;
const CHECK = { category: "exposure", name: NAME } as const;

function age(ms: number): string {
  if (ms < 2 * HOUR) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (ms < 48 * HOUR) return `${Math.round(ms / HOUR)} h`;
  return `${Math.floor(ms / (24 * HOUR))} days`;
}

function schedulerFileExists(base: string, dirs: string[], file: string): boolean {
  try {
    let parent = base;
    for (const dir of dirs) {
      parent = join(parent, dir);
      if (!lstatSync(parent).isDirectory()) return false;
    }
    return lstatSync(join(parent, file)).isFile();
  } catch {
    return false;
  }
}

/** A regular scheduler file observed for this project. */
function observedSchedulerFile(cwd: string, home: string): string | null {
  if (schedulerFileExists(cwd, [".github", "workflows"], "kit-watch.yml")) {
    return ".github/workflows/kit-watch.yml";
  }
  const name = `${watchLaunchdLabel(cwd)}.plist`;
  return schedulerFileExists(home, ["Library", "LaunchAgents"], name)
    ? `~/Library/LaunchAgents/${name}`
    : null;
}

function watchFinding(
  status: "stale" | "missing",
  detail: string,
  suggestion: string,
  evidence: SourceEvidence,
): SecurityCheckResult {
  const severity = "medium" as const;
  return {
    ...CHECK,
    status: "warn",
    severity,
    detail,
    suggestion,
    hasFindings: true,
    evidenceStatus: status,
    ...(evidence.status === "located"
      ? { expectedLocatedFindingCount: 1 }
      : { expectedReportedFindingCount: 1 }),
    findingSources: [{ severity, evidence }],
  };
}

function unverifiedCache(status: "malformed" | "unavailable"): SecurityCheckResult {
  return {
    ...CHECK,
    status: "warn",
    severity: "medium",
    detail: `Kit could not verify the last recorded watch run. ${WATCH_CACHE_FILE} is ${status}.`,
    didNotRun: true,
    scanIncomplete: true,
    evidenceStatus: status,
  };
}

export function checkWatchFreshness(
  cwd: string,
  now: number = Date.now(),
  home: string = homedir(),
): SecurityCheckResult[] {
  const snapshot = readWatchCacheSnapshot(cwd);
  if (snapshot.status === "missing") {
    const where = observedSchedulerFile(cwd, home);
    if (!where) return [];
    return [
      watchFinding(
        "missing",
        `A kit watch scheduler file (${where}) exists. ${WATCH_CACHE_FILE} is missing.`,
        "Run `kit watch run` once, then check the scheduler entry.",
        reportedFindingLabels(where, "watch-scheduled-cache-missing"),
      ),
    ];
  }
  if (snapshot.status !== "complete") return [unverifiedCache(snapshot.status)];
  const { cache, text } = snapshot;
  const elapsed = watchCacheAgeMs(cache.at, now);
  if (elapsed === undefined) return [unverifiedCache("malformed")];
  if (elapsed > WATCH_STALE_MS) {
    const when = `${age(elapsed)} ago (${cache.at.slice(0, 10)})`;
    const line = locateJsonObjectPropertyLines(text, [])?.get("at");
    return [
      watchFinding(
        "stale",
        `The last recorded kit watch run was ${when}. The cache is stale.`,
        "Run `kit watch run` now, then check the scheduler entry.",
        reportedPositionOrLabels(WATCH_CACHE_FILE, line, "watch-timestamp-stale"),
      ),
    ];
  }
  const detail = `Last recorded kit watch run ${age(elapsed)} ago.`;
  if (cache.unverified) {
    return [
      {
        ...CHECK,
        status: "warn",
        severity: "medium",
        detail: detail + " Ranking is unverified.",
        scanIncomplete: true,
        evidenceStatus: "partial",
      },
    ];
  }
  return [
    {
      ...CHECK,
      status: "pass",
      detail: `${detail} ${cache.ranked.length} open security PR(s) ranked.`,
    },
  ];
}
