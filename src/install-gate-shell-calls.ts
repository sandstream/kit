/**
 * What a call hands to a function or a `sh -c` program that runs its own arguments.
 *
 * `t(){ "$@"; }; t git push --force` runs the push, and so do `bash -c '"$@"' _ git push --force`
 * and `set -- git push --force; "$@"`. The arguments stand in the command, so they are read as one:
 * whole, and without the first one or two words where the text has a `shift`. With `eval "$2"` or a
 * bare `$1`, each argument of several words is read as a command line of its own.
 *
 * Read without execution. Pure.
 */
import { quoteWord } from "./install-gate-hooks.js";
import { shellProgram } from "./install-gate-pipe-interp.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

const ASSIGNMENT = /^([A-Za-z_]\w*)(\+?)=([\s\S]*)$/;
const KEYWORD = /^(?:if|then|else|elif|do|while|until|!|\{|\(+)$/;
const DECLARES = /^(?:export|local|declare|readonly|typeset)$/;

/** `"$@"`, `$1` or `${@}` where a command stands, also in a `-c '…'` program. */
const RUNS_ARGUMENTS =
  /(?:^|[\n;&|{]|(?<!\()\(|-\w*c\s+['"]|\b(?:do|then|else|if|while|until|time|exec|command|env|sudo|timeout\s+\S+)\s)[ \t]*(?:![ \t]+)?"?\$\{?[@*1-9]/;
/** `eval "$2"`, `sh -c "$1"`, and `$1` on its own, which the shell splits into words. */
const RUNS_ONE = /(?:\beval|\s-\w*c)\s+"?\$\{?[@*1-9]|(?:^|[\n;&|{]|(?<!\()\()[ \t]*\$\{?[@*1-9]/;
/** The function takes its first arguments for itself. */
const SKIPS = /\bshift\b|\$\{@:/;
const DEFINES = /(?<![\w$:.-])(?:function\s+([\w:.-]+)|([A-Za-z_][\w:.-]*)[ \t]*\([ \t]*\))/g;

/** The index after the array that starts in `words[at]`. */
function afterArray(words: readonly string[], at: number): number {
  let i = at;
  while (i < words.length && !words[i]!.endsWith(")")) i++;
  return i + 1;
}

/**
 * The index of the command in `words`, after keywords and assignments. `seen` gets each assignment:
 * its name, `+` for an append, and the right-hand side as written.
 */
export function commandAt(
  words: readonly string[],
  seen?: (name: string, append: string, raw: string) => void,
): number {
  let i = 0;
  let declares = false;
  while (i < words.length) {
    const m = ASSIGNMENT.exec(words[i]!.replace(/^\(+/, ""));
    if (!m) {
      declares ||= DECLARES.test(words[i]!);
      if (!KEYWORD.test(words[i]!) && !declares) break;
      i++;
      continue;
    }
    const end = m[3]!.startsWith("(") ? afterArray(words, i) : i + 1;
    seen?.(m[1]!, m[2]!, [m[3]!, ...words.slice(i + 1, end)].join(" "));
    i = end;
  }
  return i;
}

/** The arguments of a call to one of `functions`, of `set --`, or of a `-c` program; or null. */
function handedOn(
  words: readonly string[],
  functions: ReadonlySet<string>,
): readonly string[] | null {
  const head = words[0] ?? "";
  if (functions.has(head)) return words.slice(1);
  if (head === "set") return words[1] === "--" ? words.slice(2) : null;
  const shell = /\s-\w*c\s/.test(words.join(" ")) ? shellProgram(words.join(" ")) : null;
  if (typeof shell?.source !== "number") return null;
  return shell.args.slice(shell.source + 2).map(quoteWord); // after the program and its `$0`
}

/** Which readings of a call's arguments `text` asks for: all of them from the nth on, and each one. */
interface Readings {
  whole: number;
  each: boolean;
}

/** The command lines one call hands on. */
function linesOf(args: readonly string[], readings: Readings): string[] {
  const lines = args.slice(0, readings.whole).map((_arg, skip) => args.slice(skip).join(" "));
  if (!readings.each) return lines;
  const values = args.map(shellWordValue).filter((value) => /\s/.test(value));
  return [...lines, ...values.map((value) => `sh -c ${quoteWord(value)}`)];
}

/** The arguments `text` hands to its own functions and `-c` programs, as command lines; or "". */
export function calledText(text: string): string {
  const each = RUNS_ONE.test(text);
  const whole = !RUNS_ARGUMENTS.test(text) ? 0 : SKIPS.test(text) ? 3 : 1;
  if (!each && whole === 0) return "";
  const functions = new Set([...text.matchAll(DEFINES)].map((m) => m[1] ?? m[2]!));
  return shellSegments(text)
    .map(shellWords)
    .map((words) => handedOn(words.slice(commandAt(words)), functions) ?? [])
    .flatMap((args) => linesOf(args, { whole, each }))
    .join("\n");
}
