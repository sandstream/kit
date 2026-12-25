/**
 * Why a specific linter produced no evidence, in words that match what happened.
 *
 * A linter kit found and started, that exited non-zero with nothing on stdout and nothing it could
 * parse, did run: it failed. eslint 10 in a project without an eslint config (a biome project, for
 * one) exits 2 with "ESLint couldn't find an eslint.config.* file". The row used to say "eslint
 * not installed", which sends a reader to install a tool that is already there. It is still a
 * setup gap (`didNotRun`, and `--enforce` fails it); only the reason changes.
 */
import type { ExecResult } from "./utils/execFileNoThrow.js";

const MAX_REASON = 240;

/** True for a character printed as text: not a C0 control (newline aside) and not DEL. */
const printable = (ch: string): boolean => {
  const code = ch.codePointAt(0) ?? 0;
  return ch === "\n" || (code >= 0x20 && code !== 0x7f);
};

/** The first non-empty lines of `text`, on one line, without control characters, capped. */
function firstLines(text: string): string {
  const clean = [...text].filter(printable).join("");
  const lines = clean.split("\n").map((line) => line.trim());
  const joined = lines.filter(Boolean).slice(0, 3).join(" / ");
  return joined.length > MAX_REASON ? `${joined.slice(0, MAX_REASON)}…` : joined;
}

/**
 * The reason a linter that started gave no report, or undefined when it never started (then the
 * row keeps saying it is not installed).
 */
export function linterRunFailure(label: string, res: ExecResult): string | undefined {
  if (res.didNotStart) return undefined;
  const said = firstLines(res.stderr);
  // A stopped child has no exit status of its own; "exited 1" sent readers looking for a lint error.
  const base = res.timedOut
    ? `${label} did not finish within the time limit`
    : `${label} ran and exited ${res.exitCode} without a report`;
  return said ? `${base}: ${said}` : base;
}

/** The detail of a specific row whose linter produced no evidence. */
export function didNotRunDetail(label: string, issue: string | undefined): string {
  const cause = issue ?? `${label} not installed`;
  return `${cause} — this specific gate did not run (setup gap); --enforce fails CI on setup gaps`;
}
