/**
 * Which platforms a repository's CI jobs run on, and which of them ran for one pull request.
 *
 * A check's name says little: a Linux job can be called "build", and kit's own "windows-native" job
 * runs on Linux. So each check is matched to its job in `.github/workflows`, and the platform is
 * read from that job's `runs-on`, or from its matrix when `runs-on` names one. What cannot be read
 * is reported as unreadable, never left out. Text scan, no YAML dependency, like `gha-audit`.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { escapeRegExp } from "./gha-lines.js";
import { gatesPullRequests, parseJobs, type WorkflowJob } from "./gha-skip-gate.js";

export interface CiJob {
  /** The job's name in the workflow: its `name:`, else its id. */
  label: string;
  /** Matches the names GitHub gives this job's checks. */
  checkName: RegExp;
  /** Every platform the job can run on. Empty when the workflow does not say. */
  platforms: NodeJS.Platform[];
  /** The job runs on pull requests, so its missing platform matters for this one. */
  onPullRequests: boolean;
}

export interface CheckFact {
  name: string;
  conclusion: string;
}

const ORDER: readonly NodeJS.Platform[] = ["linux", "darwin", "win32"];
const PLATFORM_WORDS: ReadonlyArray<[NodeJS.Platform, RegExp]> = [
  ["linux", /(?:^|[^a-z])(?:linux|ubuntu)/i],
  ["darwin", /(?:^|[^a-z])(?:mac ?os|darwin)/i],
  ["win32", /(?:^|[^a-z])(?:windows|win(?:32|64)?(?![a-z]))/i],
];

function platformsIn(text: string): NodeJS.Platform[] {
  return PLATFORM_WORDS.filter(([, words]) => words.test(text)).map(([platform]) => platform);
}

const indentOf = (line: string): number => line.length - line.trimStart().length;
const withoutComment = (line: string): string => line.replace(/(^|\s)#.*$/, "");

/** The text of a job-level key and everything nested under it, comments removed; "" when absent. */
function jobKey(job: WorkflowJob, key: string): string {
  const lines = job.body
    .split(/\r?\n/)
    .map(withoutComment)
    .filter((l) => l.trim() !== "");
  const indent = indentOf(lines[0] ?? "");
  const at = lines.findIndex((l) => indentOf(l) === indent && l.trim().startsWith(`${key}:`));
  if (at < 0) return "";
  const rest = lines.slice(at + 1);
  const end = rest.findIndex((l) => indentOf(l) <= indent && !l.trim().startsWith("- "));
  const nested = end < 0 ? rest : rest.slice(0, end);
  return [lines[at]!.trim().slice(key.length + 1), ...nested].join("\n").trim();
}

function toCiJob(job: WorkflowJob, onPullRequests: boolean): CiJob {
  const label = jobKey(job, "name").replace(/^(['"])(.*)\1$/, "$2") || job.id;
  const literal = label
    .split(/\$\{\{.*?\}\}/)
    .map(escapeRegExp)
    .join(".*");
  const runsOn = jobKey(job, "runs-on");
  const from = /\bmatrix\./.test(runsOn) ? `${runsOn}\n${jobKey(job, "strategy")}` : runsOn;
  return {
    label,
    // GitHub appends a matrix job's values, `test (ubuntu-latest, 22)`, and puts the calling job
    // in front of a job in a reusable workflow, `release / test`.
    checkName: new RegExp(`^(?:.* / )?${literal}(?: \\(.*\\))?$`),
    platforms: platformsIn(from),
    onPullRequests,
  };
}

/** The jobs in `.github/workflows`. Null when the folder exists but cannot be read. */
export function readCiJobs(root: string): CiJob[] | null {
  const dir = join(root, ".github", "workflows");
  try {
    return readdirSync(dir)
      .sort()
      .filter((file) => /\.ya?ml$/i.test(file))
      .flatMap((file) => {
        const text = readFileSync(join(dir, file), "utf8");
        // A job that calls a workflow in this folder runs nothing itself: that file's jobs do.
        return parseJobs(text)
          .filter((job) => !/^\.\/\.github\/workflows\//.test(jobKey(job, "uses")))
          .map((job) => toCiJob(job, gatesPullRequests(text)));
      });
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? [] : null;
  }
}

/** A check that reached a verdict. Cancelled, timed out, skipped and running ones did not. */
export function checkReachedVerdict(check: { conclusion: string }): boolean {
  return ["SUCCESS", "FAILURE", "ERROR", "ACTION_REQUIRED"].includes(check.conclusion);
}

/** The platforms one check may have run on: one when it is known, several when it is not. */
function platformsOfCheck(check: CheckFact, jobs: readonly CiJob[]): NodeJS.Platform[] {
  const own = jobs.filter((job) => job.checkName.test(check.name));
  const named = platformsIn(check.name);
  if (own.length === 0) return named;
  const possible = ORDER.filter((p) => own.some((job) => job.platforms.includes(p)));
  const narrowed = possible.filter((p) => named.includes(p));
  return possible.length > 1 && narrowed.length > 0 ? narrowed : possible;
}

export interface PlatformCoverage {
  /** In a workflow, and no check that reached a verdict can have run on it. */
  missing: NodeJS.Platform[];
  /** In a workflow, and a check may have run on it, but the names do not settle which. */
  uncertain: NodeJS.Platform[];
  /** Pull-request jobs whose platform the workflow does not state. */
  unreadable: string[];
}

export function platformCoverage(
  checks: readonly CheckFact[],
  jobs: readonly CiJob[],
): PlatformCoverage {
  const ran = checks.filter(checkReachedVerdict).map((check) => platformsOfCheck(check, jobs));
  const certain = new Set(ran.filter((p) => p.length === 1).flat());
  const possible = new Set(ran.flat());
  const open = ORDER.filter(
    (p) => jobs.some((job) => job.platforms.includes(p)) && !certain.has(p),
  );
  return {
    missing: open.filter((p) => !possible.has(p)),
    uncertain: open.filter((p) => possible.has(p)),
    unreadable: jobs.filter((j) => j.onPullRequests && !j.platforms.length).map((j) => j.label),
  };
}
