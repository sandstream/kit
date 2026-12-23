/**
 * Redirections moved behind the command they belong to.
 *
 * The shell takes a redirection anywhere in a command: `>/dev/null git push --force` and
 * `git 2>&1 push --force` run the push. The readers take the first word for the command and the
 * second for its verb, so both passed. Here the words come first and the redirections last, in
 * their order. A command that is written that way already is left as it stands. Pure.
 */
import { matchesAt, wordEnd } from "./install-gate-shell-chars.js";

/** `>`, `2>>`, `&>`, `{fd}<`, `>&`, `<<-`, `<<<` and the like, but not `<(…)` or `>(…)`. */
const OPERATOR = /(?:\d+|&|\{\w+\})?(?:<<<|<<-?|<>|<&|>>|>&|>\||<|>)(?!\()/y;

/** The index after spaces and escaped newlines. */
function skipSpace(text: string, from: number): number {
  let i = from;
  while (i < text.length && (/\s/.test(text[i]!) || (text[i] === "\\" && text[i + 1] === "\n")))
    i += text[i] === "\\" ? 2 : 1;
  return i;
}

/** The end of the word at `i`: at least one character, and all of a `<(…)`. */
function tokenEnd(text: string, i: number): number {
  const end = wordEnd(text, /[<>]/.test(text[i]!) ? i + 1 : i);
  return end < 0 ? text.length : Math.max(end, i + 1);
}

/** One command's text with its redirections last, before a comment. */
export function redirectsLast(text: string): string {
  if (!/[<>]/.test(text) || /^\s*(?:\[\[|\(\()/.test(text)) return text; // `[[ a < b ]]` compares
  const words: string[] = [];
  const redirections: string[] = [];
  let moved = false;
  let i = skipSpace(text, 0);
  while (i < text.length && text[i] !== "#") {
    const operator = matchesAt(OPERATOR, text, i);
    const end = tokenEnd(
      text,
      operator < 0 ? i : Math.min(skipSpace(text, operator), text.length - 1),
    );
    (operator < 0 ? words : redirections).push(text.slice(i, end));
    moved ||= operator < 0 && redirections.length > 0;
    i = skipSpace(text, end);
  }
  return moved ? [...words, ...redirections, text.slice(i)].join(" ").trimEnd() : text;
}
