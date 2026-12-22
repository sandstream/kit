/**
 * The commands of a shell text without what `[[ … ]]` and `(( … ))` compare.
 *
 * `[[ -n "$a" && "$b" == x ]]` is one command, and `&&`, `||` and `(` in it are operators of the
 * test. A reader that splits commands there takes `"$b"` for a command kit cannot read. Such a test
 * runs nothing but its substitutions, which the caller has taken out before.
 *
 * That holds in bash, zsh and ksh. To `dash`, which is `sh` on many machines, `[[` is an ordinary
 * command: `[[ a ; npm i x ]]` and `[[ a || npm i x ]]` run npm, and `((npm i x))` is a subshell.
 * The text does not say which shell reads it, so kit does not guess. The choice is to go by what
 * can stand in a test:
 *
 * - A `;`, a lone `&` or `|`, a redirection, or words that make no comparison (`npm i x`) cannot.
 *   The text is then left as it is.
 * - What stands after `&&`, `||` or a new line stays in the text when it starts with a literal word
 *   (`[[ a || npm == x ]]` runs npm in dash). Only an operand that starts with a variable goes.
 *
 * Only a test that starts a command, outside quotes and comments, and that ends is taken out. A
 * quoted text with a separator and a word in it (`' ; npm i x ; '`) keeps the test in the text: with
 * one quote miscounted before it, such as in a here-document, it is a command and not a quote. Pure.
 */
import { quoteAfter, walkUnquoted } from "./install-gate-shell-commands.js";

/** What stands before a command: a separator, a brace, or a keyword. */
const STARTS = /(?:^|[\n;&|({]|(?:^|[\s;&|({])(?:if|elif|while|until|then|else|do|!))[ \t]*$/;
/** How far back a keyword and its spaces are looked for. */
const BEHIND = 24;
/** A longer test is left as it stands. */
const MAX_TEST = 1_000;

/** The index after the quoted text that opens at `i`, or -1. */
function afterQuote(text: string, i: number): number {
  const quote = quoteAfter("", text, i);
  for (let k = i + 1; k < text.length; k++) {
    if (text[k] === "\\" && quote !== "'") k++;
    else if (!quoteAfter(quote, text, k)) return k + 1;
  }
  return -1;
}

/** The index after the character, the escape or the quoted text at `i`, or -1. */
function next(text: string, i: number): number {
  const c = text[i]!;
  if (c === "\\") return i + 2;
  return c === "'" || c === '"' ? afterQuote(text, i) : i + 1;
}

/** The index of the `]]` that ends the test whose words start at `from`, or -1. */
function closing(text: string, from: number): number {
  const stop = Math.min(text.length, from + MAX_TEST);
  for (let i = from; i > 0 && i < stop; i = next(text, i))
    if (text[i] === "]" && /^\s\]\](?![^\s;&|)])/.test(text.slice(i - 1, i + 3))) return i;
  return -1;
}

/** The index after the `)` that closes the `(` at `open`, or -1. */
function afterGroup(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i >= 0 && i < text.length; i = next(text, i)) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")" && --depth === 0) return i + 1;
  }
  return -1;
}

/** A quoted text that would be a command if its quotes were the other way around. */
const QUOTED_COMMAND = /^['"][^]*[;&|\n`]\s*[^\s;&|][^]*['"]$/;

/** Does something stand at `i`, up to `to`, that a test cannot hold? */
function outsideATest(test: string, i: number, to: number): boolean {
  if (/^(?:[;&`]|[<>]\()/.test(test.slice(i, i + 2))) return true;
  // `^a|b$` is a word in bash, and two commands in dash.
  if (test[i] === "|") return !/^\S\|\S$/.test(test.slice(i - 1, i + 2));
  return to > i + 1 && QUOTED_COMMAND.test(test.slice(i, to));
}

/** What stands at `i`: where it ends, and what it adds to the `operand` read so far, or null after it. */
function pieceAt(test: string, i: number, operand: string): { to: number; adds: string | null } {
  if (/^(?:&&|\|\|)/.test(test.slice(i, i + 2))) return { to: i + 2, adds: null };
  if (test[i] === "(" && !/^[\s!(]*$/.test(operand)) return { to: afterGroup(test, i), adds: "()" };
  const to = next(test, i);
  if (outsideATest(test, i, to)) return { to: -1, adds: null };
  return { to, adds: /[|\n]/.test(test[i]!) ? null : test.slice(i, to) };
}

/**
 * The operands between `&&`, `||` and new lines, or null when something stands there that a test
 * cannot hold. `^(a|b)$` and `@(a|b)` are part of a word, and no command to a shell without `[[`.
 */
function operands(test: string): string[] | null {
  const out = [""];
  for (let i = 0; i < test.length;) {
    const { to, adds } = pieceAt(test, i, out.at(-1)!);
    if (to < 0) return null;
    if (adds === null) out.push("");
    else out[out.length - 1] += adds;
    i = to;
  }
  return out.map((operand) => operand.replace(/^[\s!(]+|[\s)]+$/g, ""));
}

const WORD = /(?:"(?:[^"\\]|\\[^])*"|\$\{[^{}"'`]*\}|'[^']*'|\\[^]|[^\s"'\\])+/g;
const COMPARES = /^(?:=|==|!=|=~|<|>|-(?:eq|ne|lt|le|gt|ge|nt|ot|ef))$/;
/** `< $b` compares; `> .env` writes that file in dash. */
const PLAIN_VALUE = /^(?:"?\$\{?\w+\}?"?|"?\u0001\d+\u0001"?|\d+)$/;

/** Is `operand` one that a test can hold? */
function compares(operand: string): boolean {
  const words = operand.match(WORD) ?? [];
  const bare = words.map((word) => word.replace(/"(?:[^"\\]|\\[^])*"|'[^']*'|\\[^]/g, "_"));
  const angle = bare.findIndex((word) => /[<>]/.test(word));
  if (angle >= 0 && !(angle === 1 && /^[<>]$/.test(bare[1]!) && PLAIN_VALUE.test(words[2] ?? "")))
    return false;
  if (words.length === 3) return COMPARES.test(words[1]!);
  return words.length < 2 || (words.length === 2 && /^-[A-Za-z]$/.test(words[0]!));
}

/**
 * `$b`, `"$b" == x` and `-n "$b"`; not `"$b/x.sh"` alone, which names a file dash runs. U+0001 is
 * where a caller took out a substitution.
 */
const OF_A_VARIABLE = /^(?:$|"?\s*[$\u0001](?:[^\s/]*$|\S*\s)|-[A-Za-z]\s)/;

/** What is left of the test whose text is `test`, or null when it is left as it stands. */
function leftOf(test: string): string | null {
  const found = operands(test);
  if (!found?.every(compares)) return null;
  const literal = found.slice(1).filter((operand) => !OF_A_VARIABLE.test(operand));
  return ["[[ ]]", ...literal].join(" || ");
}

/** What only a command holds: two words in a row, a dot, a path, a separator, a quote. */
const COMMAND_IN_ARITHMETIC = /[\w)}\]]\s+(?:[\w({$]|--?[A-Za-z])|\w\$|[.;'"`\n\\~]|^\s*\//;
/** `((f))`, `((1 || f))` and `((sh<x))` run a command in a shell without arithmetic commands. */
const NAME_FIRST = /(?:^|[&|])[\s(!]*[A-Za-z_]\w*(?:-\w+)*[\s)]*(?:$|[&|]|<(?!=))/;

/** The index after the `))` that ends the arithmetic whose text starts at `from`, or -1. */
function afterArithmetic(text: string, from: number): number {
  const end = afterGroup(text.slice(0, from + MAX_TEST), from - 1);
  if (end < 0 || text[end] !== ")") return -1;
  const inside = text.slice(from, end - 1);
  return COMMAND_IN_ARITHMETIC.test(inside) || NAME_FIRST.test(inside) ? -1 : end + 1;
}

/** Where the test that starts at `i` ends and what is left of it, or null when none starts there. */
function testAt(text: string, i: number): { end: number; left: string } | null {
  const opens = text.startsWith("[[", i) && /\s/.test(text[i + 2] ?? "");
  if (!opens && !/^\(\([^(]/.test(text.slice(i, i + 3))) return null;
  if (!STARTS.test(text.slice(Math.max(0, i - BEHIND), i))) return null;
  const close = opens ? closing(text, i + 3) : afterArithmetic(text, i + 2);
  if (close < 0) return null;
  if (!opens) return { end: close, left: "[[ ]]" };
  const left = leftOf(text.slice(i + 3, close));
  return left === null ? null : { end: close + 2, left };
}

/** `text` with `[[ ]]` for each test and arithmetic command in it. */
export function withoutTests(text: string): string {
  if (!/\[\[|\(\(/.test(text)) return text;
  let out = "";
  let from = 0;
  walkUnquoted(text, (i) => {
    const test = testAt(text, i);
    if (!test) return -1;
    out += text.slice(from, i) + test.left;
    from = test.end;
    return from;
  });
  return out + text.slice(from);
}
