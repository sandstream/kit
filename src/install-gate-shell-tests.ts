/**
 * The commands of a shell text without what `[[ … ]]` and `(( … ))` compare.
 *
 * `[[ -n "$a" && "$b" == x ]]` is one command, and `&&`, `||`, `<` and `(` in it are operators of the
 * test. A reader that splits commands there takes `"$b"` for a command kit cannot read. Such a test
 * runs nothing but its substitutions, which the caller has taken out before.
 *
 * Only a test that starts a command, outside quotes, and that ends is taken out. Pure.
 */

/** What stands before a command: a separator, a brace, or a keyword. */
const STARTS = /(?:^|[\n;&|({]|(?:^|[\s;&|({])(?:if|elif|while|until|then|else|do|!))[ \t]*$/;
/** How far back a keyword and its spaces are looked for. */
const BEHIND = 24;
/** A longer test is left as it stands. */
const MAX_TEST = 1_000;

/** The index after the quoted text that opens at `i`, or -1. */
function afterQuote(text: string, i: number): number {
  const quote = text[i]!;
  for (let k = i + 1; k < text.length; k++) {
    if (text[k] === "\\" && quote === '"') k++;
    else if (text[k] === quote) return k + 1;
  }
  return -1;
}

/** The index after the `]]` that ends the test whose words start at `from`, or -1. */
function afterBrackets(text: string, from: number): number {
  const stop = Math.min(text.length, from + MAX_TEST);
  for (let i = from; i < stop;) {
    const c = text[i]!;
    if (c === "]" && /^\s\]\](?![^\s;&|)])/.test(text.slice(i - 1, i + 3))) return i + 2;
    i = c === "\\" ? i + 2 : c === "'" || c === '"' ? afterQuote(text, i) : i + 1;
    if (i <= 0) return -1;
  }
  return -1;
}

/** The index after the `))` that ends the arithmetic whose text starts at `from`, or -1. */
function afterArithmetic(text: string, from: number): number {
  let depth = 0;
  for (let i = from; i < Math.min(text.length, from + MAX_TEST); i++) {
    if (/['"\n]/.test(text[i]!)) return -1; // not worth following
    if (text[i] === "(") depth++;
    else if (text[i] === ")" && --depth < 0) return text[i + 1] === ")" ? i + 2 : -1;
  }
  return -1;
}

/** Where the test that starts at `i` ends, or -1 when none starts there. */
function testEnd(text: string, i: number): number {
  const opens = text.startsWith("[[", i) && /\s/.test(text[i + 2] ?? "");
  if (!opens && !/^\(\([^(]/.test(text.slice(i, i + 3))) return -1;
  if (!STARTS.test(text.slice(Math.max(0, i - BEHIND), i))) return -1;
  return opens ? afterBrackets(text, i + 3) : afterArithmetic(text, i + 2);
}

/** `text` with `[[ ]]` for each test and arithmetic command in it. */
export function withoutTests(text: string): string {
  if (!/\[\[|\(\(/.test(text)) return text;
  let out = "";
  let from = 0;
  for (let i = 0; i < text.length;) {
    const end = testEnd(text, i);
    if (end > 0) {
      out += `${text.slice(from, i)}[[ ]]`;
      from = i = end;
      continue;
    }
    const c = text[i]!;
    i = c === "\\" ? i + 2 : c === "'" || c === '"' ? afterQuote(text, i) : i + 1;
    if (i <= 0) break; // a quote that never closes: the rest stays as it is
  }
  return out + text.slice(from);
}
