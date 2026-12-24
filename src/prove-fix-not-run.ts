/**
 * Did the tests run on the base at all? `kit prove-fix` reads a failure on the base as proof that the
 * test catches the bug, and a non-zero exit is not enough for that: a timeout, a missing program, a
 * build output the base does not have, or an import of a file the fix adds all end non-zero with no
 * test having looked at the buggy code. "Could not run" is its own answer, never a proof (kit-research
 * agentic-testbench-vs-kit).
 *
 * A text match on the runner's output, for the runners `prove-fix` names test files of (Node and the
 * JavaScript runners, pytest, Go, Rust) and for shells. An output with a failed assertion in it is a
 * test that ran, whatever else could not load.
 */
import type { ExecResult } from "./utils/execFileNoThrow.js";

/** A test ran and its assertion failed. */
const ASSERTED =
  /\bAssertionError\b|\bERR_ASSERTION\b|^E\s+assert\b|^\s*--- FAIL: |\bpanicked at\b|\bexpect\(.*\)\.\w/m;

/** What each runner prints when it could not load or build a test, with the words kit shows. */
const NOT_LOADED: readonly (readonly [RegExp, string])[] = [
  [
    /\bERR_MODULE_NOT_FOUND\b|\bCannot find (?:module|package) ['"]/,
    "a module it imports is missing",
  ],
  [/\bdoes not provide an export named\b/, "a name it imports is missing"],
  [/^Could not find '/m, "the test file is missing"],
  [/^(?:E\s+)?(?:ModuleNotFoundError|ImportError): /m, "a module or name it imports is missing"],
  [/\[(?:build|setup) failed\]|^error: could not compile\b/m, "it does not build"],
  [/^\S+\.[cm]?tsx?(?:\(\d+,\d+\)|:\d+:\d+)(?::| -) error TS\d+/m, "it does not build"],
  [
    /: (?:cannot open|can't open file) |^\S*sh: .*(?:No such file or directory|not found)$/m,
    "a file it runs is missing",
  ],
  [/ is not recognized as an internal or external command\b/, "a program it runs is missing"],
];

/** Why the run on the base says nothing about the bug, or null when a test ran there and failed. */
export function notRunReason(run: ExecResult): string | null {
  if (run.ok) return null;
  if (run.timedOut) return "it did not finish in time";
  if (run.didNotStart)
    return `the command did not start (${run.spawnErrorCode ?? "unknown error"})`;
  if (run.noNumericExitStatus) return "it was stopped before it finished";
  if (run.exitCode === 126 || run.exitCode === 127) return "a program it runs is missing";
  const output = `${run.stdout}\n${run.stderr}`;
  if (ASSERTED.test(output)) return null;
  return NOT_LOADED.find(([pattern]) => pattern.test(output))?.[1] ?? null;
}
