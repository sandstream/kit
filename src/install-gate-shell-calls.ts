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
import { scriptCommands } from "./install-gate-script-commands.js";
import { maskSubstitutions } from "./install-gate-substitutions.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

const ASSIGNMENT = /^([A-Za-z_]\w*)(\+?)=([\s\S]*)$/;
const KEYWORD = /^(?:if|then|else|elif|do|while|until|!|\{|\(+)$/;
const DECLARES = /^(?:export|local|declare|readonly|typeset)$/;

/** `"$@"`, `$1` or `${@}` where a command stands, also in a `-c '…'` program. */
const RUNS_ARGUMENTS =
  /(?:^|[\n;&|{]|(?<!\()\(|-\w*c\s+['"]|\b(?:do|then|else|if|while|until|time|exec|command|builtin|env|sudo|nohup|setsid|nice|timeout\s+\S+)\s)[ \t]*(?:![ \t]+)?"?\$\{?[@*1-9]/;
/** `eval "$2"`, `sh -c "$1"`, and `$1` on its own, which the shell splits into words. */
const RUNS_ONE = /(?:\beval|\s-\w*c)\s+"?\$\{?[@*1-9]|(?:^|[\n;&|{]|(?<!\()\()[ \t]*\$\{?[@*1-9]/;
/** The words after a `$1` that is a command. */
const AFTER_FIRST = /(?:^|[\n;&|]|\{\s)[ \t]*"?\$\{?1\}?"?([ \t]+[\w-][^\n;&|}]{0,200})/g;
const MAX_AFTER = 20;
const PROGRAM = /^["']?[\w./-]+["']?$/;
/** The function takes its first arguments for itself. */
const SKIPS = /\bshift\b|\$\{@:/;
const DEFINES = /(?<![\w$:.-])(?:function\s+([\w:.-]+)|([A-Za-z_][\w:.-]*)[ \t]*\([ \t]*\))/g;

/** The text uses an argument at all. */
const HANDS_ON = /\$\{?[@*1-9]/;
/** With more functions than this, each is read as the whole text is. */
const MAX_FUNCTIONS = 300;
const wordsIn = (text: string): string[] => text.match(/[\w:.-]+/g) ?? [];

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

const REDIRECTION = /^(?:\d+|&|\{\w+\})?(?:<<<|<<-?|<>|>>|>\||<|>)(?!\()&?([\s\S]*)$/;

/** `words` without the redirections of the call: `f > "$out"` hands on nothing. */
function withoutRedirections(words: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const redirection = REDIRECTION.exec(words[i]!);
    if (!redirection) out.push(words[i]!);
    else if (redirection[1] === "") i++; // the target is the next word
  }
  return out;
}

/** The arguments of a call to one of `functions`, of `set --`, or of a `-c` program; or null. */
function handedOn(
  words: readonly string[],
  functions: ReadonlyMap<string, Readings>,
): readonly string[] | null {
  const head = words[0] ?? "";
  if (functions.has(head)) return withoutRedirections(words.slice(1));
  if (head === "set") return words[1] === "--" ? words.slice(2) : null;
  const shell = /\s-\w*c\s/.test(words.join(" ")) ? shellProgram(words.join(" ")) : null;
  if (typeof shell?.source !== "number") return null;
  return shell.args.slice(shell.source + 2).map(quoteWord); // after the program and its `$0`
}

/** Which readings of a call's arguments `text` asks for: all of them from the nth on, and each one. */
interface Readings {
  whole: number;
  each: boolean;
  /** What stands after a `$1` that is a command: ` push --force` in `$1 push --force`. */
  after: readonly string[];
}

/** `text` with the arguments of a call in place of `$1`, `"$2"` and so on. */
const withArguments = (text: string, args: readonly string[]): string =>
  text.replace(/"\$\{?([1-9])\}?"|\$\{?([1-9])\}?/g, (_m, a?: string, b?: string) => {
    return args[Number(a ?? b) - 1] ?? "";
  });

/** The command lines one call hands on. */
function linesOf(args: readonly string[], readings: Readings): string[] {
  const lines = args.slice(0, readings.whole).map((_arg, skip) => args.slice(skip).join(" "));
  // `f $(true) git push`: a substitution outside quotes can print nothing.
  const said = args.findIndex((arg) => !/^\u0005\d+\u0005$/.test(arg));
  if (lines.length > 0 && said > 0) lines.push(args.slice(said).join(" "));
  if (PROGRAM.test(args[0] ?? ""))
    for (const rest of readings.after) lines.push(withArguments(`$1${rest}`, args));
  if (!readings.each) return lines;
  const values = args.map(shellWordValue).filter((value) => /\s/.test(value));
  return [...lines, ...values.map((value) => `sh -c ${quoteWord(value)}`)];
}

/** How `text` reads the arguments it is given. */
function readingsOf(text: string): Readings {
  const whole = !RUNS_ARGUMENTS.test(text) ? 0 : SKIPS.test(text) ? 3 : 1;
  const after = whole ? [...text.matchAll(AFTER_FIRST)].map((m) => m[1]!) : [];
  return { whole, each: RUNS_ONE.test(text), after: [...new Set(after)].slice(0, MAX_AFTER) };
}

const runsSome = (r: Readings): boolean => r.whole > 0 || r.each;

/** The names `text` defines more often than kit finds a body for: one stands in a quoted text. */
function withoutBody(text: string, found: readonly { name: string }[]): string[] {
  const names = [...text.matchAll(DEFINES)].map((m) => m[1] ?? m[2]!);
  const count = (list: readonly string[], name: string) => list.filter((n) => n === name).length;
  const bodies = found.map((f) => f.name);
  return [...new Set(names)].filter((name) => count(names, name) > count(bodies, name));
}

/**
 * How each function of `text` reads its arguments. One that hands them to another that runs them
 * (`g(){ f "$@"; }`) runs them too. One whose body kit does not find reads them as the whole text
 * does.
 */
function functionReadings(text: string, all: Readings): Map<string, Readings> {
  const read = scriptCommands(text)?.functions ?? [];
  const functions = read.length > MAX_FUNCTIONS ? [] : read;
  const out = new Map(withoutBody(text, functions).map((name) => [name, all]));
  const bodies = functions.map(({ name, from, to }) => ({ name, body: text.slice(from, to) }));
  for (const { name, body } of bodies)
    if (!out.has(name) && runsSome(readingsOf(body))) out.set(name, readingsOf(body));
  const handsOn = bodies.filter(({ body }) => HANDS_ON.test(body));
  for (let more = true; more;) {
    const found = handsOn.filter(
      (f) => !out.has(f.name) && wordsIn(f.body).some((w) => out.has(w)),
    );
    for (const { name } of found) out.set(name, all);
    more = found.length > 0;
  }
  return out;
}

/** The arguments `text` hands to its own functions and `-c` programs, as command lines; or "". */
export function calledText(text: string): string {
  const all = readingsOf(text);
  if (!runsSome(all)) return "";
  const functions = functionReadings(text, all);
  // `f $(tr . ' ')` hands on what the substitution prints, not the words in it.
  const { masked, bodies } = maskSubstitutions(text, "$", (i) => `\u0005${i}\u0005`);
  const unmasked = (line: string): string =>
    line.replace(
      /\u0005(\d+)\u0005/g,
      (_m, i: string) => `$(${unmasked(bodies[Number(i)] ?? "")})`,
    );
  // The commands in backticks, which `maskSubstitutions` leaves where they stand.
  const ticked = [...masked.matchAll(/`([^`\n]{1,500})`/g)].map((m) => m[1]!);
  return [masked, ...bodies, ...ticked]
    .flatMap(shellSegments)
    .map((segment) => {
      const words = shellWords(segment);
      const call = words.slice(commandAt(words));
      return linesOf(handedOn(call, functions) ?? [], functions.get(call[0] ?? "") ?? all);
    })
    .flat()
    .map(unmasked)
    .join("\n");
}
