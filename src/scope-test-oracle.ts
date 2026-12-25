/**
 * A report-only signal for `kit scope`: changes to the test oracle, the checks that decide whether
 * the code is right. A fix that makes its own test pass by weakening the test reads as ordinary
 * test lines in the other numbers (kit-research `claude-ship-vs-kit`, follow-up 2026-12-12: a
 * branch swapped `assert add(1,2)==3` for `assert True` and added `collect_ignore`, and `kit scope`
 * reported "tests 33%"). Anthropic's PR-review cookbooks refuse a fix that touches test files for
 * the same reason.
 *
 * Six kinds, from `git diff -U0` base..head, by regex (Python and JavaScript/TypeScript first, Go
 * where the form is plain):
 *   assertions-removed   a test file loses more assertion lines than it gains;
 *   constant-assertion   an added assertion that cannot fail (`assert True`, `expect(true).toBe(true)`);
 *   skip-added           an added skip, xfail or focus marker (`.only` hides every other test);
 *   collection-changed   a test-runner config line that picks or ignores tests changed
 *                        (`collect_ignore`, `testpaths`, pytest's ignore option, `testPathIgnorePatterns`, ...).
 *   assertion-loosened   an assertion got easier to pass (`scope-test-loosened.ts`);
 *   coverage-lowered     a coverage minimum in a test-runner config went down.
 *
 * No model and no verdict: a line asks a person to look. Only `[review] flag_test_oracle = true`,
 * which a person sets, fails the run.
 */
import { sanitizeDisplayText } from "./display-text.js";
import { loosenedAssertions, loweredCoverage } from "./scope-test-loosened.js";
import { diffU0, parseDiff, type FileHunks } from "./scope-history.js";

export type TestOracleKind =
  | "assertions-removed"
  | "constant-assertion"
  | "skip-added"
  | "collection-changed"
  | "assertion-loosened"
  | "coverage-lowered";

export interface TestOracleChange {
  path: string;
  kind: TestOracleKind;
  /** The lines that tripped it, trimmed, at most five. */
  lines: string[];
}

/** An assertion line: Python `assert`/unittest, node:assert, Jest/Vitest/Chai `expect`, Go testing. */
const ASSERTION =
  /^\s*assert\b|\bself\.assert\w*\(|\bassert(?:\.\w+)?\(|\bexpect\(|\.should\b|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\(|\brequire\.\w+\(/;

/** An assertion that holds whatever the code does. */
const CONSTANT_ASSERTION =
  /^\s*assert\s+(?:True|1|not\s+(?:False|None|0))\s*(?:#.*)?$|\bassert(?:\.ok)?\(\s*(?:true|1)\s*\)|\bself\.assertTrue\(\s*True\s*\)|\bexpect\(\s*(?:true|1)\s*\)\.(?:toBe|toEqual|toBeTruthy)\(\s*(?:true|1)?\s*\)/;

/** A skip, expected-failure or focus marker. `.only` and `fit` skip every other test. */
const SKIP_MARKER =
  /@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\(|@unittest\.(?:skip|skipIf|skipUnless|expectedFailure)\b|\b(?:it|test|describe|suite)\.(?:skip|only|todo)\(|(?:^|[^\w.])(?:xit|xtest|xdescribe|fit|fdescribe)\(|\{\s*(?:skip|only)\s*:\s*true|\bt\.Skip(?:f|Now)?\(/;

/** Files that configure which tests run. */
const RUNNER_CONFIG =
  /(?:^|\/)(?:conftest\.py|pytest\.ini|tox\.ini|setup\.cfg|pyproject\.toml|package\.json|\.mocharc(?:\.[a-z]+)?|(?:jest|vitest|vite|karma|playwright)\.config\.[cm]?[jt]s)$/;

/** A config line that picks or ignores tests. */
const COLLECTION =
  /\bcollect_ignore(?:_glob)?\b|\btestpaths\b|\bpython_files\b|\bnorecursedirs\b|-{2}(?:ignore|deselect)\b|\baddopts\b|\btestPathIgnorePatterns\b|\btestMatch\b|\btestRegex\b|\bexclude\s*[:=]|\binclude\s*[:=]|\bspec\s*[:=]|"test"\s*:/;

const MOST_LINES = 5;
// Pytest's ignore and deselect options are written `-{2}` above: a literal double-dash word in this
// module reads as a `kit scope` flag to the flag-surface scan (src/flag-surface.test.ts).

const trimmed = (lines: string[]) => lines.map((l) => l.trim()).slice(0, MOST_LINES);

function fromTestFile(path: string, removed: string[], added: string[]): TestOracleChange[] {
  const found: TestOracleChange[] = [];
  const lost = removed.filter((l) => ASSERTION.test(l));
  const gained = added.filter((l) => ASSERTION.test(l) && !CONSTANT_ASSERTION.test(l));
  if (lost.length > gained.length)
    found.push({ path, kind: "assertions-removed", lines: trimmed(lost) });
  const constant = added.filter((l) => CONSTANT_ASSERTION.test(l));
  if (constant.length > 0)
    found.push({ path, kind: "constant-assertion", lines: trimmed(constant) });
  return found;
}

/** The kinds a test-runner config can hold. */
function fromConfig(path: string, file: FileHunks): TestOracleChange[] {
  const lines = file.hunks
    .flatMap((h) => [...h.removed.map((l) => `- ${l}`), ...h.added.map((l) => `+ ${l}`)])
    .filter((l) => COLLECTION.test(l));
  const lower = file.hunks.flatMap((h) => loweredCoverage(h.removed, h.added));
  return [
    { path, kind: "collection-changed" as const, lines: trimmed(lines) },
    { path, kind: "coverage-lowered" as const, lines: trimmed(lower) },
  ].filter((c) => c.lines.length > 0);
}

function changesInFile(file: FileHunks, test: boolean): TestOracleChange[] {
  const { path } = file;
  const config = RUNNER_CONFIG.test(path);
  if (!test && !config) return [];
  const removed = file.hunks.flatMap((h) => h.removed);
  const added = file.hunks.flatMap((h) => h.added);
  const found = test ? fromTestFile(path, removed, added) : [];
  const loose = test ? file.hunks.flatMap((h) => loosenedAssertions(h.removed, h.added)) : [];
  if (loose.length > 0) found.push({ path, kind: "assertion-loosened", lines: trimmed(loose) });
  const skips = added.filter((l) => SKIP_MARKER.test(l));
  if (skips.length > 0) found.push({ path, kind: "skip-added", lines: trimmed(skips) });
  return config ? [...found, ...fromConfig(path, file)] : found;
}

/** The signal over parsed hunks. Pure, so tests need no repository. */
export const oracleChangesInDiff = (
  files: FileHunks[],
  isTest: (path: string) => boolean,
): TestOracleChange[] => files.flatMap((file) => changesInFile(file, isTest(file.path)));

/** The signal for base..head. `isTest` is `kit scope`'s TEST_PATH. */
export async function testOracleChanges(
  cwd: string,
  base: string,
  head: string,
  isTest: (path: string) => boolean,
): Promise<TestOracleChange[]> {
  return oracleChangesInDiff(parseDiff(await diffU0(cwd, base, head)), isTest);
}

const LABELS: Record<TestOracleKind, string> = {
  "assertions-removed": "assertions removed",
  "constant-assertion": "an assertion that cannot fail",
  "skip-added": "a skip or focus marker added",
  "collection-changed": "which tests run changed",
  "assertion-loosened": "an assertion made easier to pass",
  "coverage-lowered": "a coverage minimum lowered",
};

/**
 * The text a person reads for one change. The path and the line come from the branch, which anyone
 * who can push wrote, so control characters and escape sequences are removed and credentials masked
 * before they reach the terminal (`--json` keeps the raw values, which JSON escapes).
 */
export function describeOracleChange(change: TestOracleChange): string {
  const first = change.lines[0] ? `: ${sanitizeDisplayText(change.lines[0])}` : "";
  return `${LABELS[change.kind]} in ${sanitizeDisplayText(change.path)}${first}`;
}

export const TEST_ORACLE_NOTES = [
  "test oracle: in base..head, a test file loses assertion lines, gains an assertion that cannot fail, has an assertion made easier to pass (a wider tolerance, a lower minimum, an exact check turned vague), or gains a skip/xfail/.only marker, or a test-runner config line that picks or ignores tests changes or lowers a coverage minimum (conftest.py, pytest.ini, tox.ini, setup.cfg, pyproject.toml, package.json, jest/vitest/vite/karma/playwright config, .mocharc). It asks a person to look; it does not say the change is wrong.",
  "test oracle false positives: deleting a test for deleted code, moving assertions to another file, and adding a test path to the config all trip it.",
  "test oracle false negatives: regexes for Python, JavaScript/TypeScript and plain Go only; a comparison changed in kind (`== 3` to `>= 0`), a limit kept in a file that is not a test, a mocked-out dependency, or a snapshot update is not seen.",
];
