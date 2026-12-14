/**
 * `kit scope`: how far a branch has drifted from its first commit, measured from git alone.
 *
 * Three numbers, each against the merge-base with the default branch (or `--base`):
 *   growth      lines changed now ÷ lines changed at the start commit;
 *   spread      files touched outside the start commit's file set, split into new production
 *               files, existing production files and tests;
 *   test share  test lines added ÷ all lines added (with the test : prod counts).
 * The start commit is the first commit on the branch after the base, or `--start`, because a
 * rebase or a scaffold commit moves it. Its scope is the branch as it stood at that commit.
 *
 * One more number is report-only: `behind`, the commits the base ref (the default branch, or
 * `--base`) has that the head does not (the commits `git rev-list head..base` lists, GitHub's `behind_by`).
 * Growth is measured from the merge-base, so it cannot see them; a branch can be 1.0× and still
 * untested with ten merges that landed on main since (kit-research prs-doubled-every-45-days-vs-kit).
 *
 * Three report-only signals ride along: a network call replaced by a random pick from a literal
 * collection, blocks of lines removed and later re-added (src/scope-history.ts), and changes to the
 * test oracle: assertions lost, constant assertions, skip markers, test collection (src/scope-test-oracle.ts).
 *
 * Only git plumbing through execFile (no shell). No model, and no verdict: a number over a
 * threshold a person set routes the branch to that person (ADR-0007).
 */
import { TEST_FILE } from "./check-standards.js";
import {
  fakedCalls,
  roundTrips,
  SIGNAL_NOTES,
  type FakedCall,
  type RoundTrips,
} from "./scope-history.js";
import {
  testOracleChanges,
  TEST_ORACLE_NOTES,
  type TestOracleChange,
} from "./scope-test-oracle.js";
import { loosenedSettings, LOOSENED_NOTE, type LoosenedSetting } from "./scope-loosened.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

/**
 * The one test-path pattern `kit scope` counts with: `TEST_FILE` from check-standards.ts
 * (`.test.`/`.spec.` in any extension, so `.test.tsx`/`.spec.jsx` too, and test directories),
 * plus Go `_test.go` and Python `test_*.py`/`*_test.py`. git prints `/` on every OS.
 */
export const TEST_PATH = new RegExp(
  `${TEST_FILE.source}|_test\\.go$|(?:^|/)test_[^/]*\\.py$|_test\\.py$`,
);

export interface ScopeReport {
  base: string;
  start: string;
  head: string;
  /** Lines added + deleted, base..start. */
  startLines: number;
  /** Lines added + deleted, base..head. */
  changedLines: number;
  /** changedLines ÷ startLines; null when the start changed no line. */
  growth: number | null;
  startFiles: number;
  changedFiles: number;
  outOfSet: { count: number; newProd: string[]; existingProd: string[]; tests: string[] };
  added: { test: number; prod: number };
  /** Test lines added ÷ all lines added; null when nothing was added. */
  testShare: number | null;
  /** Non-test files where a network call was removed and a random pick added (base..head). */
  fakedCalls: FakedCall[];
  /** Test-oracle changes: assertions lost, constant assertions, skips, collection (base..head). */
  testOracle: TestOracleChange[];
  /** Check settings the branch loosened, base..head: strict types off, a .kit.toml limit raised (src/scope-loosened.ts). */
  loosened: LoosenedSetting[];
  /** Blocks of added lines removed and re-added later, per file (first-parent). */
  roundTrips: RoundTrips;
  /** Commits `ref` has that the head does not, as of the last fetch of `ref`. Report only. */
  behind: { ref: string; commits: number };
  /** What the two signals above can and cannot see. */
  notes: string[];
}

export interface ScopeOptions {
  cwd: string;
  /** A ref to take the merge-base with; default: the default branch. */
  base?: string;
  /** The start commit; default: the first commit on the branch after the base. */
  start?: string;
  /** The tip to measure; default HEAD. */
  head?: string;
}

class ScopeError extends Error {}

/** The head has no commit of its own after the base (for example, the default branch itself): nothing to measure. */
export class NoBranchCommitsError extends ScopeError {}

async function git(cwd: string, args: string[]): Promise<string> {
  const r = await execFileNoThrow("git", args, { cwd, timeout: 30_000 });
  if (!r.ok) throw new ScopeError(`git ${args[0]} failed: ${r.stderr.trim() || "no output"}`);
  return r.stdout;
}

async function commitOf(cwd: string, ref: string): Promise<string | null> {
  const r = await execFileNoThrow("git", ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], {
    cwd,
    timeout: 10_000,
  });
  return r.ok ? r.stdout.trim() : null;
}

/** The default branch: origin/HEAD when set, else the first of origin/main, origin/master, main, master. */
async function defaultBranch(cwd: string): Promise<string> {
  const r = await execFileNoThrow(
    "git",
    ["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
    { cwd, timeout: 10_000 },
  );
  const candidates = [
    r.ok ? r.stdout.trim() : "",
    "origin/main",
    "origin/master",
    "main",
    "master",
  ];
  for (const ref of candidates.filter(Boolean)) if (await commitOf(cwd, ref)) return ref;
  throw new ScopeError("no default branch found (origin/HEAD, main or master); pass --base <ref>");
}

async function resolveStart(cwd: string, base: string, head: string, start?: string) {
  if (start) {
    const sha = await commitOf(cwd, start);
    if (!sha) throw new ScopeError(`--start ${start} is not a commit`);
    const inRange = await execFileNoThrow("git", ["merge-base", "--is-ancestor", base, sha], {
      cwd,
      timeout: 10_000,
    });
    const onBranch = await execFileNoThrow("git", ["merge-base", "--is-ancestor", sha, head], {
      cwd,
      timeout: 10_000,
    });
    if (!inRange.ok || !onBranch.ok || sha === base)
      throw new ScopeError(`--start ${start} is not a commit between the base and ${head}`);
    return sha;
  }
  const first = (await branchCommits(cwd, base, head))[0];
  if (!first)
    throw new NoBranchCommitsError(
      `no commit on this branch after the base (${base.slice(0, 12)})`,
    );
  return first;
}

/** The branch's first-parent commits after the base, oldest first. */
async function branchCommits(cwd: string, base: string, head: string): Promise<string[]> {
  const list = await git(cwd, ["rev-list", "--reverse", "--first-parent", `${base}..${head}`]);
  return list
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

interface FileStat {
  path: string;
  added: number;
  deleted: number;
}

/** `git diff --numstat -z`: `added\tdeleted\tpath\0` per file; binary files show `-`. */
async function numstat(cwd: string, from: string, to: string): Promise<FileStat[]> {
  const out = await git(cwd, ["diff", "--numstat", "-z", "--no-renames", from, to, "--"]);
  return out
    .split("\0")
    .filter(Boolean)
    .map((record) => {
      const [added, deleted, ...rest] = record.split("\t");
      const count = (value: string) => (value === "-" ? 0 : Number(value));
      return { path: rest.join("\t"), added: count(added), deleted: count(deleted) };
    });
}

async function addedPaths(cwd: string, from: string, to: string): Promise<Set<string>> {
  const out = await git(cwd, [
    "diff",
    "--name-only",
    "-z",
    "--no-renames",
    "--diff-filter=A",
    from,
    to,
    "--",
  ]);
  return new Set(out.split("\0").filter(Boolean));
}

const lines = (stats: FileStat[]) => stats.reduce((sum, f) => sum + f.added + f.deleted, 0);
const ratio = (a: number, b: number) => (b > 0 ? a / b : null);

/** Measure the branch. Throws ScopeError when git cannot answer. */
export async function measureScope(options: ScopeOptions): Promise<ScopeReport> {
  const { cwd } = options;
  const head = (await commitOf(cwd, options.head ?? "HEAD")) ?? "";
  if (!head) throw new ScopeError(`${options.head ?? "HEAD"} is not a commit`);
  const baseRef = options.base ?? (await defaultBranch(cwd));
  if (!(await commitOf(cwd, baseRef))) throw new ScopeError(`--base ${baseRef} is not a commit`);
  const base = (await git(cwd, ["merge-base", head, baseRef])).trim();
  const start = await resolveStart(cwd, base, head, options.start);
  const atStart = await numstat(cwd, base, start);
  const now = await numstat(cwd, base, head);
  const created = await addedPaths(cwd, base, head);
  const scope = new Set(atStart.map((f) => f.path));
  const outside = now.map((f) => f.path).filter((path) => !scope.has(path));
  const tests = outside.filter((path) => TEST_PATH.test(path));
  const prod = outside.filter((path) => !TEST_PATH.test(path));
  const test = now.filter((f) => TEST_PATH.test(f.path)).reduce((sum, f) => sum + f.added, 0);
  const all = now.reduce((sum, f) => sum + f.added, 0);
  const startLines = lines(atStart);
  const changedLines = lines(now);
  const isTest = (path: string) => TEST_PATH.test(path);
  // One sha per line; counted here rather than with rev-list's own count option.
  const behind = (await git(cwd, ["rev-list", `${head}..${baseRef}`]))
    .split("\n")
    .filter((line) => line.trim().length > 0).length;
  const trips = await roundTrips(cwd, base, await branchCommits(cwd, base, head), isTest);
  return {
    base,
    start,
    head,
    startLines,
    changedLines,
    growth: ratio(changedLines, startLines),
    startFiles: atStart.length,
    changedFiles: now.length,
    outOfSet: {
      count: outside.length,
      newProd: prod.filter((path) => created.has(path)),
      existingProd: prod.filter((path) => !created.has(path)),
      tests,
    },
    added: { test, prod: all - test },
    testShare: ratio(test, all),
    fakedCalls: await fakedCalls(cwd, base, head, isTest, trips),
    testOracle: await testOracleChanges(cwd, base, head, isTest),
    loosened: await loosenedSettings(cwd, base, head),
    roundTrips: trips,
    behind: { ref: baseRef, commits: behind },
    notes: [...SIGNAL_NOTES, ...TEST_ORACLE_NOTES, LOOSENED_NOTE],
  };
}
