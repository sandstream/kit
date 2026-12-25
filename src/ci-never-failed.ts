/**
 * `kit gha-audit --never-failed`: the checks of the newest pull request that failed in none of the
 * last failed workflow runs.
 *
 * A check that has never stopped anything is either guarding something nobody has broken yet, or it
 * cannot fail (a typo in a condition, `|| true`, a scanner reading an empty folder), and a green tick
 * looks the same for both. kit-research `aisoc-vs-kit` measured kit's own CI: 20 of 35 checks had no
 * failure in the last 300 failed runs. This is a list for a person to read, not a verdict: it changes
 * no exit code and does not say that a check is broken or can go.
 *
 * Declared limits: GitHub Actions only; a run that failed and passed on a re-run is not among the
 * failed runs; a renamed job counts under its new name.
 */
type Read = (url: string) => Promise<unknown>;
type Row = Record<string, unknown>;

export interface NeverFailed {
  /** Failed runs whose jobs were read, and the dates of the first and last. */
  runs: number;
  from: string;
  to: string;
  /** Actions checks on the newest pull request's commit. */
  checks: number;
  neverFailed: string[];
  /** Those of `neverFailed` that did not run on that commit, so a failure could not show there. */
  skipped: string[];
}

/** GitHub's answers are read up to 1 MB; 30 runs stay well under it. */
const PAGE = 30;
const AT_ONCE = 8;
const FAILED = new Set(["failure", "timed_out"]);

function rows(answer: unknown, key: string): Row[] {
  const list = (answer as Row | null)?.[key];
  if (!Array.isArray(list)) throw new Error(`GitHub did not answer with ${key}`);
  return list.filter((row): row is Row => row !== null && typeof row === "object");
}

async function failedRuns(base: string, read: Read, limit: number): Promise<Row[]> {
  const runs: Row[] = [];
  for (let page = 1; runs.length < limit; page++) {
    const url = `${base}/actions/runs?status=failure&per_page=${PAGE}&page=${page}`;
    const found = rows(await read(url), "workflow_runs");
    runs.push(...found);
    if (found.length < PAGE) break;
  }
  return runs.slice(0, limit);
}

/** The names of the jobs that failed in `runs`, in any attempt. */
async function failedJobs(base: string, read: Read, runs: readonly Row[]): Promise<Set<string>> {
  const failed = new Set<string>();
  const queue = [...runs];
  const work = async () => {
    for (let run = queue.shift(); run; run = queue.shift()) {
      const url = `${base}/actions/runs/${Number(run.id)}/jobs?filter=all&per_page=100`;
      for (const job of rows(await read(url), "jobs")) {
        if (FAILED.has(String(job.conclusion))) failed.add(String(job.name));
      }
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, work));
  return failed;
}

/** Reads GitHub and compares; throws when an answer is missing, so a gap never reads as a list. */
export async function neverFailedChecks(
  base: string,
  read: Read,
  limit: number,
): Promise<NeverFailed> {
  const [newest] = rows(
    await read(`${base}/actions/runs?event=pull_request&per_page=1`),
    "workflow_runs",
  );
  const sha = String(newest?.head_sha ?? "");
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("no pull request has run a workflow");
  const checks = rows(await read(`${base}/commits/${sha}/check-runs?per_page=100`), "check_runs")
    .filter((check) => (check.app as Row | undefined)?.slug === "github-actions")
    .map((check) => ({ name: String(check.name), skipped: check.conclusion === "skipped" }));
  const runs = await failedRuns(base, read, limit);
  const failed = await failedJobs(base, read, runs);
  const never = checks.filter((check) => !failed.has(check.name));
  const names = (list: typeof checks) => [...new Set(list.map((c) => c.name))].sort();
  const dates = runs.map((run) => String(run.created_at).slice(0, 10)).sort();
  return {
    runs: runs.length,
    from: dates[0] ?? "",
    to: dates.at(-1) ?? "",
    checks: names(checks).length,
    neverFailed: names(never),
    skipped: names(never.filter((check) => check.skipped)),
  };
}

/** The list as text lines. */
export function neverFailedLines(found: NeverFailed): string[] {
  const { runs, checks, neverFailed, skipped } = found;
  if (runs === 0) return ["No failed workflow run to compare with, so nothing can be said."];
  return [
    `${neverFailed.length} of ${checks} checks did not fail in the last ${runs} failed runs (${found.from} to ${found.to}):`,
    ...neverFailed.map((n) => `  ${n}${skipped.includes(n) ? " (skipped on the newest one)" : ""}`),
    ...(neverFailed.length > 0
      ? ["Not a verdict: break what a check guards once, on a branch, to see that it can fail."]
      : []),
  ];
}
