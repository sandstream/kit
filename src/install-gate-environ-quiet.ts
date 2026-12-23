/**
 * Searches of a process's environment that print nothing of it.
 *
 * `tr '\0' '\n' < /proc/7/environ | grep -q TOKEN` is how a test proves that a token did not leak:
 * the answer is an exit code, as with `env | grep -q TOKEN`. `head -c1 /proc/7/environ >/dev/null`
 * only asks whether the file can be read. Both are taken out before the token reader looks.
 *
 * Every stage must be one of the few below, with plain arguments and no redirection but to
 * `/dev/null`. A `tee`, a `sed`, a `grep` without `-q` or a substitution leaves the text as it is.
 * `-q` counts only where `grep` reads it as an option: in `grep -e -q -e .` it is a pattern.
 * Read without execution. Pure.
 */

import { shellWords, shellWordValue } from "./install-gate-words.js";

/** A word that runs nothing: `$x` may stand in it, `$(…)` and backticks may not. `$()` is what the
 * gate leaves of a substitution that it reads on its own. */
const ARGUMENT = String.raw`(?:"(?:[^"${"`"}$\\]|\\.|\$\w|\$\(\))*"|"\$\{\w+\}"|'[^']*'|(?:[\w./:*?[\]\\$=^,+-]|\$\(\))+)`;
const NOTHING = String.raw`(?:2>\s*/dev/null|2>&1)`;
const words = (heads: string, more = "") =>
  new RegExp(
    String.raw`^\s*(?:sudo\s+(?:-n\s+)?)?(?:${heads})(?:\s+(?:${NOTHING}${more}|<\s*${ARGUMENT}|${ARGUMENT}))*\s*$`,
  );
const PASSES_ON = words("cat|tr|head|tail|cut");
const SEARCH = words("[ef]?grep");
const READS_ONLY = words("cat|head|tail", String.raw`|1?>\s*/dev/null|&>\s*/dev/null`);
const DISCARDS = /(?:^|\s)(?:1|&)?>\s*\/dev\/null/;

/** What a command starts after, and what it ends before, on one line. */
const BEFORE =
  /(?:;|&&|\|\||(?<!\$)[({!]|\b(?:do|then|else|if|elif|while|until)\s)(?!.*(?:;|&&|\|\||(?<!\$)[({!]|\b(?:do|then|else|if|elif|while|until)\s))/;
const AFTER = /;|&&|\|\||(?<!\$\()\)|$/;
const COMMENT = /^\s*#/;
/** The text gives one of these names another meaning. */
const RENAMED =
  /\b(?:cat|tr|head|tail|cut|[ef]?grep|sudo)\s*\(\s*\)|\bfunction\s+(?:cat|tr|head|tail|cut|[ef]?grep|sudo)\b|\balias\s/;
/** A longer command is left to the reader. */
const MAX_COMMAND = 500;

/** Options of `grep` without a value. */
const FLAGS = /^-[acEFGhHiIlLnorRsTuUvwxyzZbP]+$/;
/** The same with `-q` among them, and perhaps a pattern behind it: `-qF`, `-qe x`. */
const QUIET =
  /^(?:-[acEFGhHiIlLnorRsTuUvwxyzZbP]*q[acEFGhHiIlLnorRsTuUvwxyzZbPq]*(?:e.*)?|--quiet|--silent)$/s;

/**
 * Does `stage` give `grep` a `-q` that it reads as an option? In `-e -q`, `-eq` and `-mq` it is a
 * value. So it counts only before the first word that is not a plain option without a value: an
 * option with a value, one kit does not know, `--`, an operand, or a `$x` that can hold any of them.
 */
function asksOnly(stage: string): boolean {
  const plain = stage.replace(new RegExp(String.raw`${NOTHING}|<\s*${ARGUMENT}`, "g"), " ");
  const words = shellWords(plain).slice(1).map(shellWordValue);
  return QUIET.test(words.find((word) => !FLAGS.test(word)) ?? "");
}

/** Does the pipeline `text` print nothing it reads? */
function isQuiet(text: string): boolean {
  const stages = text.split("|");
  const last = stages.pop()!;
  if (stages.length === 0) return READS_ONLY.test(last) && DISCARDS.test(last);
  return stages.every((stage) => PASSES_ON.test(stage)) && SEARCH.test(last) && asksOnly(last);
}

/** `command` with `:` in place of each such search. */
export function withoutQuietSearches(command: string): string {
  if (!command.includes("/environ") || RENAMED.test(command)) return command;
  return command
    .split("\n")
    .map((line) => {
      const at = line.indexOf("/environ");
      if (at < 0 || line.length > 4 * MAX_COMMAND) return line;
      if (COMMENT.test(line)) return ""; // in a `sh -c` program, whose comments are still there
      const before = line.slice(0, at);
      const start = BEFORE.exec(before);
      const from = start ? start.index + start[0].length : 0;
      const to = at + AFTER.exec(line.slice(at))!.index;
      const quiet = to - from <= MAX_COMMAND && isQuiet(line.slice(from, to));
      return quiet ? `${line.slice(0, from)} : ${line.slice(to)}` : line;
    })
    .join("\n");
}
