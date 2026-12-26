/**
 * Where to start: files that are both hard and often changed.
 *
 * A list of over-limit functions does not say which one costs the most. A hard file nobody touches
 * costs little; one that changes every day costs every day. This row multiplies the two: commits in
 * the last six months, from git, times the weight of the file's functions over the limits kit
 * already measures (kit-research `energy-state-analyzer-vs-kit`; on kit itself ten files carried
 * 83 % of the weight).
 *
 * It is advice: the row is never a finding, does not count in the score and fails nothing. Test files,
 * merges, and commits that touch more than 50 files (a rename, a formatter) are left out. No git, no
 * history or no hard file gives no row.
 */
import type { ComplexityFinding } from "./standards-general-scan.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const SHOWN = 5;
const MAX_FILES_PER_COMMIT = 50;
const MIN_COMMITS = 2;
/** A function this far over the complexity limit weighs double. */
const FAR_OVER = 5 / 3;

interface Limits {
  maxComplexity: number;
  maxFunctionLines: number;
}

export interface History {
  /** Commits per file, by its path from the scanned directory, with `/`. */
  commits: Map<string, number>;
  /** True for a shallow clone: older commits are missing, so the counts are too low. */
  shallow: boolean;
}

interface Hotspot {
  file: string;
  commits: number;
  weight: number;
  worst: ComplexityFinding;
}

function weightOf(f: ComplexityFinding, limits: Limits): number {
  const long = f.kind !== "module" && f.length > limits.maxFunctionLines ? 4 : 0;
  if (f.ccn <= limits.maxComplexity) return long;
  return long + (f.ccn > limits.maxComplexity * FAR_OVER ? 9 : 4);
}

/** The files that are hard and changed at least twice, the costliest first. Pure. */
export function rankHotspots(
  findings: ComplexityFinding[],
  commits: ReadonlyMap<string, number>,
  limits: Limits,
): Hotspot[] {
  const byFile = new Map<string, Hotspot>();
  for (const f of findings) {
    const weight = weightOf(f, limits);
    const changes = commits.get(f.file) ?? 0;
    if (weight === 0 || changes < MIN_COMMITS) continue;
    const spot = byFile.get(f.file) ?? { file: f.file, commits: changes, weight: 0, worst: f };
    spot.weight += weight;
    if (f.ccn > spot.worst.ccn) spot.worst = f;
    byFile.set(f.file, spot);
  }
  return [...byFile.values()].sort(
    (a, b) => b.commits * b.weight - a.commits * a.weight || a.file.localeCompare(b.file),
  );
}

/** Count commits per file in `git log --name-only` output with a NUL before each commit. Pure. */
export function countCommits(log: string): Map<string, number> {
  const commits = new Map<string, number>();
  for (const commit of log.split("\0")) {
    const files = new Set(commit.split(/\r?\n/).filter(Boolean));
    if (files.size > MAX_FILES_PER_COMMIT) continue;
    for (const file of files) commits.set(file, (commits.get(file) ?? 0) + 1);
  }
  return commits;
}

/** The last six months of history under `cwd`, or null without git or on any failure. */
export async function readHistory(cwd: string): Promise<History | null> {
  const git = (args: string[]) =>
    execFileNoThrow("git", ["-c", "core.quotePath=false", ...args], {
      cwd,
      timeout: 30_000,
      maxBuffer: 64 * 1024 * 1024,
    });
  const range = ["--since=6.months", "--no-merges", "--relative", "--name-only"];
  const log = await git(["log", ...range, "--format=format:%x00"]);
  if (!log.ok || log.truncated) return null;
  const shallow = await git(["rev-parse", "--is-shallow-repository"]);
  return { commits: countCommits(log.stdout), shallow: shallow.stdout.trim() === "true" };
}

/** What the row says, or null when no file is both hard and often changed. Pure. */
export function describeHotspots(
  spots: Hotspot[],
  shallow: boolean,
): { detail: string; files: string[] } | null {
  if (spots.length === 0) return null;
  const costs = spots.map((s) => s.commits * s.weight);
  const sum = (n: number[]) => n.reduce((a, b) => a + b, 0);
  const share = Math.round((100 * sum(costs.slice(0, SHOWN))) / sum(costs));
  const plenty = spots.length > SHOWN;
  return {
    detail:
      `${spots.length} file(s) are both over a limit and often changed (six months of git)` +
      `${plenty ? `; the ${SHOWN} below carry ${share}% of the cost` : ""}. Start at the top. Advice, not a gate` +
      `${shallow ? ". Shallow clone: older commits are not counted" : ""}`,
    files: spots
      .slice(0, SHOWN)
      .map((s) => `${s.file}: ${s.commits} commits; worst: ${s.worst.fn} (CCN ${s.worst.ccn})`),
  };
}
