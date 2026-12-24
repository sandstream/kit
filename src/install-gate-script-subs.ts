/**
 * Command substitutions as single words, so a script's text can be split into commands and words.
 *
 * `DIR="$(cd "$(dirname "$0")" && pwd)"` holds quotes inside quotes and spaces inside a word; the
 * plain word splitter (`install-gate-words`) reads it as several words. Each `$(…)`, backtick and
 * `<(…)` is replaced by one placeholder word and its body is kept, balanced and quote-aware.
 *
 * Read without execution. Pure.
 */
import { quoteAfter } from "./install-gate-shell-chars.js";

/** What stands between two placeholders' marks: the index of the body in `bodies`. */
const MARK = "\u0001";
const PLACEHOLDER = /\u0001(\d+)\u0001/g;

export interface Masked {
  text: string;
  /** The body of each substitution, and its text as written. */
  bodies: { body: string; raw: string }[];
  /** More unclosed substitutions than are searched for: what they hold was not read. */
  unread: boolean;
}

/** Substitutions inside quotes inside substitutions: past this depth the text is read as unclosed. */
const MAX_NESTED = 32;

/** The index after the quoted string that starts at `i` (`"` strings may hold substitutions). */
function skipQuoted(text: string, i: number, nested = 0): number {
  const quote = quoteAfter("", text, i);
  for (let k = i + 1; k < text.length; k++) {
    if (text[k] === text[i]) return k + 1;
    if (quote === "'") continue;
    if (text[k] === "\\") k++;
    else if (quote === '"' && text[k] === "$" && text[k + 1] === "(")
      k = closing(text, k + 1, nested + 1) - 1;
  }
  return text.length;
}

/** The index after the `)` that closes the `(` at `open`, or the end of the text. */
function closing(text: string, open: number, nested = 0): number {
  if (nested > MAX_NESTED) return text.length + 1;
  let depth = 0;
  for (let k = open; k < text.length; k++) {
    const c = text[k]!;
    if (c === "\\") k++;
    else if (c === "'" || c === '"') k = skipQuoted(text, k, nested) - 1;
    else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return k + 1;
  }
  return text.length + 1;
}

/** The end of the substitution that starts at `i` and where its body begins, or null. */
function substitutionAt(text: string, i: number): { from: number; end: number } | null {
  const two = text.slice(i, i + 2);
  if (two === "$(" || two === "<(" || two === ">(") {
    const end = closing(text, i + 1);
    return end > text.length ? null : { from: i + 2, end };
  }
  if (text[i] !== "`") return null;
  const m = /^`(?:\\[\s\S]|[^`\\])*`/.exec(text.slice(i));
  return m ? { from: i + 1, end: i + m[0].length } : null;
}

/** Each unclosed `$(` is searched to the end of the text, so only a few are: the rest stay as text. */
const MAX_UNCLOSED = 8;

const opensSubstitution = (text: string, i: number, double: boolean): boolean =>
  text[i] === "`" ||
  (text[i + 1] === "(" && (text[i] === "$" || (!double && (text[i] === "<" || text[i] === ">"))));

/** Does a comment start at `i`? */
const commentAt = (text: string, i: number): boolean =>
  text[i] === "#" && (i === 0 || /[\s;|&()]/.test(text[i - 1]!));

/** Copies text while it replaces each outermost substitution and drops comments. */
class Masking {
  private readonly bodies: Masked["bodies"] = [];
  private out = "";
  private double = false;
  private unclosed = 0;
  private i = 0;

  constructor(private readonly text: string) {}

  run(): Masked {
    while (this.i < this.text.length) if (!this.substitution()) this.character();
    return { text: this.out, bodies: this.bodies, unread: this.unclosed >= MAX_UNCLOSED };
  }

  private substitution(): boolean {
    const { text, i } = this;
    if (this.unclosed >= MAX_UNCLOSED || !opensSubstitution(text, i, this.double)) return false;
    const sub = substitutionAt(text, i);
    if (!sub) {
      this.unclosed++;
      return false;
    }
    this.bodies.push({ body: text.slice(sub.from, sub.end - 1), raw: text.slice(i, sub.end) });
    this.out += `${MARK}${this.bodies.length - 1}${MARK}`;
    this.i = sub.end;
    return true;
  }

  private copy(end: number): void {
    this.out += this.text.slice(this.i, end);
    this.i = end;
  }

  private character(): void {
    const { text, i } = this;
    if (text[i] === "\\") return this.copy(i + 2);
    if (text[i] === '"') this.double = !this.double;
    if (this.double) return this.copy(i + 1);
    if (text[i] === "'") return this.copy(skipQuoted(text, i));
    if (!commentAt(text, i)) return this.copy(i + 1);
    const end = text.indexOf("\n", i);
    this.i = end < 0 ? text.length : end;
  }
}

/** `text` without its comments, and with each outermost substitution as one placeholder word. */
export const maskSubstitutions = (text: string): Masked => new Masking(text).run();

/** `word` with its placeholders written back as they were. */
export const unmask = (word: string, masked: Masked): string =>
  word.replace(PLACEHOLDER, (_m, k: string) => masked.bodies[Number(k)]?.raw ?? "");

/** The substitution bodies a word holds. */
export const bodiesIn = (word: string, masked: Masked): string[] =>
  [...word.matchAll(PLACEHOLDER)].map((m) => masked.bodies[Number(m[1])]?.body ?? "");

/** The body when a placeholder starts at `i` of `word`, and where it ends, or null. */
export function bodyAt(
  word: string,
  i: number,
  masked: Masked,
): { body: string; end: number } | null {
  if (word[i] !== MARK) return null;
  const end = word.indexOf(MARK, i + 1);
  const found = masked.bodies[Number(word.slice(i + 1, end))];
  return end > 0 && found ? { body: found.body, end: end + 1 } : null;
}

/** Where a `case` pattern can start: after `case … in`, and after each `;;`. */
const CASE_OPENER = /(?:^|[\s;&|(])case\s[^\n]*?\sin(?=\s)|;;&?|;&/g;

/** The index of the `)` that ends the `case` pattern at `from`, or -1: a pattern stays on its line. */
function patternEnd(text: string, from: number): number {
  let quote = "";
  for (let i = text[from] === "(" ? from + 1 : from; i < text.length && i < from + 500; i++) {
    const c = text[i]!;
    if (c === "\\" && quote !== "'") i++;
    else if (quote) {
      if (c === quote) quote = "";
    } else if (c === ")") return i;
    else if (c === "\n" || c === "(") return -1;
    else if (c === "'" || c === '"') quote = c;
  }
  return -1;
}

/** `text` with its `case` patterns blanked: `docs/*|./x.sh)` names files to match, not to run. */
export function withoutCasePatterns(text: string): string {
  let out = "";
  let at = 0;
  for (const m of text.matchAll(CASE_OPENER)) {
    const start = m.index + m[0].length;
    const from = start + /^\s*/.exec(text.slice(start, start + 500))![0].length;
    const end = /^esac\b/.test(text.slice(from, from + 5)) ? -1 : patternEnd(text, from);
    if (end < 0 || m.index < at) continue;
    out += `${text.slice(at, from)}${" ".repeat(end + 1 - from)}`;
    at = end + 1;
  }
  return out + text.slice(at);
}

/** `text` with the values of each array (`FILES=(a.sh b.sh)`) blanked: they are data, not commands. */
export function withoutArrays(text: string): string {
  let out = "";
  let at = 0;
  let unclosed = 0;
  for (const m of text.matchAll(/(?<=[\s;]|^)\w+\+?=(?=\()/g)) {
    const from = m.index + m[0].length;
    const end = m.index < at ? -1 : closing(text, from);
    if (end > text.length && ++unclosed >= MAX_UNCLOSED) break;
    if (end < 0 || end > text.length) continue;
    // `$` keeps the variable unknown: kit does not follow an array's values.
    out += `${text.slice(at, from)}$${" ".repeat(end - from - 1)}`;
    at = end;
  }
  return out + text.slice(at);
}
