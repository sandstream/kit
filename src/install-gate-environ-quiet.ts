/**
 * Searches of a process's environment that print nothing of it.
 *
 * `tr '\0' '\n' < /proc/7/environ | grep -q TOKEN` is how a test proves that a token did not leak:
 * the answer is an exit code, as with `env | grep -q TOKEN`. `head -c1 /proc/7/environ >/dev/null`
 * only asks whether the file can be read. Both are taken out before the token reader looks.
 *
 * Every stage must be one of the few below, with plain arguments and no redirection but to
 * `/dev/null`. A `tee`, a `sed`, a `grep` without `-q` or a substitution leaves the text as it is.
 * Read without execution. Pure.
 */

/** A word that runs nothing: `$x` may stand in it, `$(…)` and backticks may not. `$()` is what the
 * gate leaves of a substitution that it reads on its own. */
const ARGUMENT = String.raw`(?:"(?:[^"${"`"}$\\]|\\.|\$\w|\$\(\))*"|"\$\{\w+\}"|'[^']*'|(?:[\w./:*?[\]\\$=^,+-]|\$\(\))+)`;
const NOTHING = String.raw`(?:2>\s*/dev/null|2>&1)`;
const words = (heads: string, more = "") =>
  new RegExp(
    String.raw`^\s*(?:sudo\s+(?:-n\s+)?)?(?:${heads})(?:\s+(?:${NOTHING}${more}|<\s*${ARGUMENT}|${ARGUMENT}))*\s*$`,
  );
const PASSES_ON = words("cat|tr|head|tail|cut");
const ASKS = /^\s*[ef]?grep\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*q/;
const SEARCH = words("[ef]?grep");
const READS_ONLY = words("cat|head|tail", String.raw`|1?>\s*/dev/null|&>\s*/dev/null`);
const DISCARDS = /(?:^|\s)(?:1|&)?>\s*\/dev\/null/;

/** What a command starts after, and what it ends before, on one line. */
const BEFORE =
  /(?:;|&&|\|\||(?<!\$)[({!]|\b(?:do|then|else|if|elif|while|until)\s)(?!.*(?:;|&&|\|\||(?<!\$)[({!]|\b(?:do|then|else|if|elif|while|until)\s))/;
const AFTER = /;|&&|\|\||(?<!\$\()\)|$/;
const COMMENT = /^\s*#/;
/** A longer command is left to the reader. */
const MAX_COMMAND = 500;

/** Does the pipeline `text` print nothing it reads? */
function isQuiet(text: string): boolean {
  const stages = text.split("|");
  const last = stages.pop()!;
  if (stages.length === 0) return READS_ONLY.test(last) && DISCARDS.test(last);
  return stages.every((stage) => PASSES_ON.test(stage)) && ASKS.test(last) && SEARCH.test(last);
}

/** `command` with `:` in place of each such search. */
export function withoutQuietSearches(command: string): string {
  if (!command.includes("/environ")) return command;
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
