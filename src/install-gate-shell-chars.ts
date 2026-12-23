/**
 * The characters of a shell text: quotes, escapes, comments and where a word ends. The scanners of
 * `gate-bash` share these, so a quote that ends for one of them ends for all. Pure.
 */

/** What ends a word, unquoted. */
export const DELIMITERS = new Set(" \t\n\r\v\f;|&()<>");

/**
 * The quote that is open after the character at `i`, when `quote` was open before it. `$'…'` is a
 * quote of its own: a backslash escapes in it, so `$'it\\'s'` ends at the last quote.
 */
export function quoteAfter(quote: string, text: string, i: number): string {
  const char = text[i]!;
  if (quote) return char === quote.at(-1) ? "" : quote;
  if (char === "'") return text[i - 1] === "$" && text[i - 2] !== "\\" ? "$'" : char;
  return char === '"' ? char : "";
}

/** Quotes and operators inside a shell comment have no syntax. Leave the newline for the caller. */
export function commentEnd(text: string, i: number): number {
  if (text[i] !== "#") return -1;
  const end = text.indexOf("\n", i);
  return end < 0 ? text.length : end - 1;
}

/** The last index of the comment or the escaped character that starts at `i`, or -1. */
function skippedEnd(text: string, i: number, quote: string, wordStart: boolean): number {
  if (!quote && wordStart && text[i] === "#") return commentEnd(text, i);
  return text[i] === "\\" && quote !== "'" && i + 1 < text.length ? i + 1 : -1;
}

/**
 * Call `visit` for each character that is not quoted, escaped or in a comment. It returns the index
 * to go on from, or -1 for the next one.
 */
export function walkUnquoted(text: string, visit: (i: number) => number): void {
  let quote = "";
  let wordStart = true;
  for (let i = 0; i < text.length; i++) {
    const skipped = skippedEnd(text, i, quote, wordStart);
    if (skipped >= 0) {
      wordStart &&= text[i] === "#" || text[skipped] === "\n";
      i = skipped;
      continue;
    }
    const after = quoteAfter(quote, text, i);
    if (quote || after) {
      quote = after;
      wordStart = false;
      continue;
    }
    const next = visit(i);
    wordStart = next >= 0 || DELIMITERS.has(text[i]!);
    if (next >= 0) i = next - 1;
  }
}

/** What closes the part of a word that opens at `i`: `(…)`, `${…}` or backticks; or "". */
function partCloser(text: string, i: number): string {
  if (text[i] === "(") return ")";
  if (text[i] === "`") return "`";
  return text[i] === "$" && text[i + 1] === "{" ? "}" : "";
}

/**
 * The end of the word at `from`, or -1 when it does not end. Quotes, `$(…)`, `@(…)`, `${…}` and
 * backticks belong to it, with the spaces in them.
 */
export function wordEnd(text: string, from: number, ahead = text.length): number {
  const limit = Math.min(text.length, from + ahead);
  const parts: string[] = [];
  let quote = "";
  for (let i = from; i < limit; i++) {
    const char = text[i]!;
    if (char === "\\" && quote !== "'") i++;
    else if (quote || char === "'" || char === '"') quote = quoteAfter(quote, text, i);
    else if (char === parts.at(-1)) parts.pop();
    else if (partCloser(text, i)) parts.push(partCloser(text, i));
    else if (parts.length === 0 && DELIMITERS.has(char)) return i;
  }
  return -1;
}

/** The end of `pattern`, a sticky one, at `at`, or -1. */
export const matchesAt = (pattern: RegExp, text: string, at: number): number => {
  pattern.lastIndex = at;
  return pattern.test(text) ? pattern.lastIndex : -1;
};
