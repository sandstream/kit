/**
 * The variables a shell command gives a value, and the command with those values written in.
 *
 * `git push --force` was refused and `X="git push --force"; $X` passed: every reader saw the word
 * `$X`. The value stands in the same command, so it is written in, and the result is gated beside
 * the command as typed (`splitHeredocs`).
 *
 * A variable given several values is written in with each of them in turn, wherever in the command
 * it was set: a loop, a branch or a function can run in another order than the text. What a value
 * takes from elsewhere stays as it is, so `K="node $S/cli.js"; $K x` still shows that `node` runs.
 * `$(which git)` is `git`.
 *
 * A variable the command never sets comes from the environment, and kit does not know its value. A
 * few names say by convention which tool they hold (`$PYTHON`, `$SHELL`), and are read as that tool.
 *
 * Declared limits: values from a file the command sources; edits of a value (`${X#a}`) and indirect
 * names (`${!X}`), which stay unknown; and, with several variables of several values, every mix.
 *
 * Read without execution. Pure.
 */
import { NestedBudget, UnreadableNesting } from "./install-gate-nested-budget.js";
import type { Refusal } from "./install-gate-next-step.js";
import { quotedCommandBodies } from "./install-gate-quoted.js";
import { inScriptFile, warnsOnly } from "./install-gate-script-rule.js";
import { calledText, commandAt } from "./install-gate-shell-calls.js";
import { maskSubstitutions, substitutionBodies } from "./install-gate-substitutions.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

/** Each variable's values in this command; null is one kit cannot read. */
type ShellVars = Map<string, (string | null)[]>;

/** Values read for one variable; past it, one more unknown value is added. */
const MAX_VALUES = 8;
/** A longer value is unknown: `A=$A$A` doubles it each time. */
const MAX_VALUE = 10_000;

/**
 * Marks the value of an array: its words as written, quotes kept. `"${A[@]}"` is one word for each
 * element, although it stands in quotes, so there the value closes them.
 */
const ARRAY = "\u0002";

/** Marks the value of a name reference (`declare -n r=X`): the variable it stands for. */
const NAMES = "\u0003";
/** `declare -n`, `local -n` or `typeset -n` (`export -n` is something else). */
const NAME_REFERENCE = /(?:^| )(?:declare|local|typeset)(?: -\w+)*? -\w*n\w*(?= |$)/;

/** The text variables and calls add to one command; a command past it is refused as unreadable. */
const MAX_WRITTEN = 60_000;

/**
 * The same in a script file, which is warned of (`install-gate-script-rule`). The script is still
 * read, with fewer values or as it stands: a push in a long script must not hide behind a variable.
 */
const TOO_MANY_VALUES: Refusal = {
  reason:
    "UNREADABLE COMMAND: the values of its variables make more text than kit reads, so kit did " +
    "not read every value",
  refusal: "unreadable nested command",
};

/** What a variable holds by convention when the command does not set it. */
const CONVENTION = new Map([
  ["SHELL", "sh"],
  ["PYTHON", "python3"],
  ["PYTHON3", "python3"],
  ["NODE", "node"],
  ["MAKE", "make"],
  ["CC", "cc"],
  ["CXX", "c++"],
  ["EDITOR", "vi"],
  ["PAGER", "less"],
]);

/** `$NAME`, `${NAME}`, `${NAME[@]}` and `${NAME:-default}`. */
const REFERENCE =
  /\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:\[[@*]\])?(?::?[-=]([^{}"'`$\\]{0,500}))?\})/y;
const READERS = new Set(["read", "mapfile", "readarray", "getopts"]);
/** `$(which git)`, `$(command -v git)`: the path of the program it names. */
const LOOKUP = /\$\(\s*(?:which|command\s+-v|type\s+-[pP])\s+([\w./-]{1,200})\s*\)/g;

/** `value` as text the shell has already expanded; what it takes from elsewhere stays readable. */
function written(value: string, quote: string): string {
  const syntax = quote ? /["`\\]/g : /\$\(\)|["'`\\;|&<>()#]/g;
  return value.replace(syntax, (m) => (m === "$()" ? m : `\\${m}`));
}

/** The value of `values` in the `turn`th reading. */
const inTurn = (values: readonly (string | null)[], turn: number) =>
  values[Math.min(turn, values.length - 1)];

/** The text the reference `m` stands for in the `turn`th reading, or undefined when unknown. */
function valueOf(m: RegExpExecArray, vars: ShellVars, turn: number, quote: string) {
  const name = m[1] ?? m[2]!;
  const values = vars.get(name) ?? [m[3] || (CONVENTION.get(name) ?? null)];
  let value = inTurn(values, turn);
  if (value?.startsWith(NAMES)) value = inTurn(vars.get(value.slice(1)) ?? [], turn);
  if (value === null || value === undefined || value.startsWith(NAMES)) return undefined;
  if (value.startsWith(ARRAY)) return quote ? `"${value.slice(1)}"` : value.slice(1);
  return written(value, quote);
}

/** Where the comment that starts at `i` ends, or -1. An apostrophe in a comment opens no quote. */
function commentEnd(text: string, i: number): number {
  if (text[i] !== "#" || !/[\s;|&()]/.test(text[i - 1] ?? " ")) return -1;
  const end = text.indexOf("\n", i);
  return end < 0 ? text.length : end;
}

/** The quote that is open after `c`, when `quote` was open before it. */
function quoteAfter(quote: string, c: string): string {
  if (c === quote) return "";
  return !quote && (c === "'" || c === '"') ? c : quote;
}

/** Where each `$` stands that the shell expands, and the quote it stands in. */
function* dollars(text: string): Generator<[number, string]> {
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const comment = quote ? -1 : commentEnd(text, i);
    if (comment >= 0) i = comment;
    else if (c === "\\" && quote !== "'") i++;
    else if (c === "$" && quote !== "'") yield [i, quote];
    else quote = quoteAfter(quote, c);
  }
}

/** `text` with each known variable written in, outside single quotes. */
function writeIn(text: string, vars: ShellVars, turn: number): string {
  const parts: string[] = [];
  let last = 0;
  for (const [i, quote] of dollars(text)) {
    REFERENCE.lastIndex = i;
    const m = REFERENCE.exec(text);
    const value = m ? valueOf(m, vars, turn, quote) : undefined;
    if (!m || value === undefined) continue;
    parts.push(text.slice(last, i), value);
    last = i + m[0].length;
  }
  return parts.length === 0 ? text : parts.join("") + text.slice(last);
}

function assign(vars: ShellVars, name: string, value: string | null): void {
  const values = vars.get(name) ?? [];
  if (values.length > MAX_VALUES || values.includes(value)) return;
  vars.set(name, [...values, values.length === MAX_VALUES ? null : value]);
  // Setting a name reference sets the variable it stands for.
  for (const v of values) if (v?.startsWith(NAMES)) assign(vars, v.slice(1), value);
}

/** A right-hand side without its quotes, known variables written in; null when kit cannot read it. */
function valueFrom(raw: string, vars: ShellVars): string | null {
  if (raw.length > MAX_VALUE) return null;
  const value = shellWordValue(writeIn(raw, vars, MAX_VALUES));
  return value.length > MAX_VALUE || value.includes("`") ? null : value;
}

/** The words of an array, known variables written in. */
function arrayFrom(raw: string, vars: ShellVars): string | null {
  const words = raw.length > MAX_VALUE ? "`" : writeIn(raw, vars, MAX_VALUES);
  return words.length > MAX_VALUE || words.includes("`") ? null : ARRAY + words;
}

/** `X+=b` after `X=a`; null when the value before it is not in the command. */
function appended(before: string | null | undefined, added: string | null): string | null {
  if (typeof before !== "string" || added === null) return null;
  const all = added.startsWith(ARRAY) ? `${before} ${added.slice(1)}` : before + added;
  return all.length > MAX_VALUE ? null : all;
}

/** The end of the array that opens at `open`, or -1. */
function arrayEnd(text: string, open: number): number {
  let quote = "";
  for (let i = open + 1; i < text.length; i++) {
    const c = text[i]!;
    if (c === "\\" && quote !== "'") i++;
    else if (!quote && c === ")" && text[i - 1] !== "(") return i;
    else quote = quoteAfter(quote, c);
  }
  return -1;
}

/** `text` with each `A=(…)` on one line, so its elements are not read as commands. */
function joinArrays(text: string): string {
  let out = "";
  let at = 0;
  for (const m of text.matchAll(/(?<=^|[\s;(])[A-Za-z_]\w*\+?=\(/g)) {
    if (m.index < at) continue;
    const end = arrayEnd(text, m.index + m[0].length - 1);
    if (end < 0) break; // an array that is not closed: the rest is read as it stands
    out += text.slice(at, m.index) + text.slice(m.index, end + 1).replace(/\n/g, " ");
    at = end + 1;
  }
  return out + text.slice(at);
}

/** `for X in a b`: each word is a value of `X`. */
function readLoop(words: readonly string[], vars: ShellVars): void {
  const [, name, , ...items] = words;
  if (!name || !/^\w+$/.test(name)) return;
  if (items.length === 0) assign(vars, name, null);
  for (const item of items) assign(vars, name, valueFrom(item, vars));
}

/** The values one command sets. */
function readSegment(segment: string, vars: ShellVars): void {
  const words = shellWords(segment);
  const names = NAME_REFERENCE.test(segment);
  const at = commandAt(words, (name, append, raw) => {
    const array = raw.startsWith("(") && raw.endsWith(")");
    const value = array ? arrayFrom(raw.slice(1, -1), vars) : valueFrom(raw, vars);
    if (names) return assign(vars, name, value && NAMES + value);
    assign(vars, name, append ? appended(vars.get(name)?.at(-1), value) : value);
  });
  if (words[at] === "for") readLoop(words.slice(at), vars);
  // `declare -n r` alone: kit does not follow what `r` is set to later.
  const unread = names ? 0 : READERS.has(words[at] ?? "") ? at + 1 : words.length;
  for (const w of words.slice(unread)) if (/^\w+$/.test(w)) assign(vars, w, null);
}

/** Every variable `command` sets, also in the commands inside it: a child shell inherits them. */
function shellVars(texts: readonly string[]): ShellVars {
  const vars: ShellVars = new Map();
  for (const text of texts) {
    if (!/=|\b(?:read|mapfile|readarray|getopts|for)\b/.test(text)) continue;
    const { masked } = maskSubstitutions(text, "$", () => "$()");
    for (const part of [masked, ...substitutionBodies(text)])
      for (const segment of shellSegments(part)) readSegment(segment, vars);
  }
  return vars;
}

/**
 * `command`, and each command string quoted in it, with its known variables written in; once for
 * each value of the variable that has the most. Text past the budget throws `UnreadableNesting`;
 * in a script file, as many values are read as fit.
 */
export function resolvedTexts(command: string): { text: string; quoted: boolean }[] {
  const budget = new NestedBudget();
  const plain = command.includes("$")
    ? joinArrays(command).replace(LOOKUP, (_m, name: string) => name)
    : command;
  const bodies = quotedCommandBodies(plain);
  const vars = shellVars([plain, ...bodies]);
  let turns = Math.max(1, ...[...vars.values()].map((v) => v.length));
  if (turns > 1 && turns * plain.length > MAX_WRITTEN) {
    if (!warnsOnly(TOO_MANY_VALUES)) throw new UnreadableNesting();
    turns = Math.max(1, Math.floor(MAX_WRITTEN / plain.length));
  }
  const out = new Map<string, boolean>();
  for (const [i, source] of [plain, ...bodies].entries())
    for (let turn = 0; turn < turns; turn++) {
      const text = writeIn(source, vars, turn);
      if (!out.has(text)) budget.spend(text.length);
      out.set(text, (out.get(text) ?? true) && i > 0);
    }
  return [...out].map(([text, quoted]) => ({ text, quoted }));
}

/**
 * The last answer: each of the gate's readers takes the same command apart again. The answer for a
 * script file may hold fewer values, so it never stands for the same text typed.
 */
let last = { command: "", script: false, texts: [] as string[] };

/** The texts of `resolvedTexts`, and what calls hand on, that the command as typed does not say. */
export function withVariables(command: string): string[] {
  if (!command.includes("$")) return [];
  const script = inScriptFile();
  if (last.command === command && last.script === script) return last.texts;
  const typed = new Set([command, ...quotedCommandBodies(command)]);
  const texts = resolvedTexts(command).map((r) => r.text);
  const called = texts.map(calledText).filter(Boolean);
  const all = [...new Set([...texts, ...called])].filter((text) => !typed.has(text));
  if (all.reduce((sum, text) => sum + text.length, 0) > MAX_WRITTEN) {
    if (warnsOnly(TOO_MANY_VALUES)) return [];
    throw new UnreadableNesting();
  }
  last = { command, script, texts: all };
  return all;
}
