/**
 * What the quotes of a command text say: which backticks open a command, and whether every
 * substitution in it is only text.
 *
 * The scan follows quotes, escapes and comments at the top level and does not enter a
 * substitution, so its answer can be wrong after one. `shellBackticks` only adds text to read, and
 * `substitutesNothing` answers yes only when nothing outside single quotes could mislead it. Pure.
 */
import { quoteAfter } from "./install-gate-shell-chars.js";

/** Text between two backticks, and where the first one stands. */
export interface BacktickSpan {
  text: string;
  index: number;
}

/** Does a `#` at `i` start a comment: is it the first character of a word? */
const startsComment = (text: string, i: number): boolean =>
  text[i] === "#" && (i === 0 || /[\s;|&()]/.test(text[i - 1]!));

/** The end of the `'…'` or `$'…'` that opens at `open`, or of the text. */
function singleQuoteEnd(text: string, open: number): number {
  let end = indexOrEnd(text, "'", open + 1);
  if (quoteAfter("", text, open) === "'") return end;
  for (end = open + 1; end < text.length && text[end] !== "'"; end++) if (text[end] === "\\") end++;
  return Math.min(end, text.length);
}

/** The index of `mark` at or after `from`, or the end of the text. */
function indexOrEnd(text: string, mark: string, from: number): number {
  const at = text.indexOf(mark, from);
  return at < 0 ? text.length : at;
}

/**
 * Call `visit` for each character that is not escaped, in single quotes or in a comment, and for
 * the `#` that starts one. `visit` may return the index to go on from. Returns whether every quote
 * was closed.
 */
function scanText(text: string, visit: (i: number, quoted: boolean) => number | void): boolean {
  let quoted = false;
  let closed = true;
  let i = 0;
  while (i < text.length) {
    if (text[i] === "\\") {
      i += 2;
      continue;
    }
    if (!quoted && text[i] === "'") {
      const end = singleQuoteEnd(text, i);
      closed = end < text.length;
      i = end + 1;
      continue;
    }
    if (text[i] === '"') quoted = !quoted;
    const next = visit(i, quoted) ?? i + 1;
    i = !quoted && startsComment(text, i) ? indexOrEnd(text, "\n", i) : next;
  }
  return closed && !quoted;
}

/** The backtick pairs as the shell makes them: a quoted, escaped or commented one opens nothing. */
export function shellBackticks(text: string): BacktickSpan[] {
  const out: BacktickSpan[] = [];
  scanText(text, (i) => {
    if (text[i] !== "`") return undefined;
    let end = i + 1;
    while (end < text.length && text[end] !== "`") end += text[end] === "\\" ? 2 : 1;
    if (end >= text.length) return text.length;
    if (end > i + 1) out.push({ text: text.slice(i + 1, end), index: i });
    return end + 1;
  });
  return out;
}

/** Commands that print, search or send their arguments, and run and store none of them. */
const DATA_COMMAND =
  /^(?:echo|printf(?!\s+-)|grep|rg|cat|head|tail|wc|jq|cd|true|git\s+(?:commit|tag)|gh\s+(?:api|pr|issue|release))(?=\s|$)/;
/**
 * Commands that may stand beside those: `git add -A && git commit -m '…'`. Without a quote such a
 * stage holds none of the text, and one that no pipe feeds is not given it.
 */
const BESIDE =
  /^(?:git|npm|pnpm|yarn|node|ls|mkdir|touch|false|set|pwd|sleep|date|test|\[|kit)(?=\s|$)[^'"]*$/;
const DISCARDS = /(?:[12&]?>\s*\/dev\/null|2>&1)(?=[\s;|&]|$)/y;

/**
 * Is every `$(…)` and backtick in `text` inert, because it stands in single quotes in a command
 * that only takes it as data (`git commit -m '…'`, `echo '…' | grep x`)?
 *
 * Single quotes alone do not say so: `bash -c '…'`, `eval`, `trap`, a git alias or a file written
 * now and run later all run such text. So the answer is no as soon as any stage is not one of
 * `DATA_COMMAND` or `BESIDE`, a file is written or read by a redirect, or an unquoted character could make this
 * scan lose track: a substitution or `${`, `$'…'`, grouping, a comment, or a quote left open.
 */
export function substitutesNothing(text: string): boolean {
  if (!text.includes("'")) return false;
  let from = 0;
  let fed = false;
  let plain = true;
  const stage = (end: number) => {
    const own = text.slice(from, end).trim();
    plain &&= !own || DATA_COMMAND.test(own) || (!fed && BESIDE.test(own));
  };
  const closed = scanText(text, (i, quoted) => {
    const c = text[i]!;
    if (c === "`" || (c === "$" && /[({'"]/.test(text[i + 1] ?? ""))) plain = false;
    if (quoted || c === '"') return undefined;
    DISCARDS.lastIndex = i;
    if (DISCARDS.test(text)) return DISCARDS.lastIndex;
    if (/[<>(){}#]/.test(c)) plain = false;
    if (/[;|&\n]/.test(c)) {
      // `|&` and a pipe that ends its line still feed what comes after them.
      const goesOn = fed && !text.slice(from, i).trim();
      stage(i);
      fed = goesOn || (c === "|" && text[i - 1] !== "|" && text[i + 1] !== "|");
      from = i + 1;
    }
    return undefined;
  });
  stage(text.length);
  return plain && closed;
}
