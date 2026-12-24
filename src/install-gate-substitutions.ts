/**
 * The bodies of `$(…)`, `<(…)`, `>(…)` and backticks in a command text, read to their end.
 *
 * Each reader used to have its own pattern for these, such as `\$\(([^()]{1,2000})\)`. A body
 * longer than the bound did not match, so its command was not read and the gate passed it. The
 * scanner here has no bound and takes one pass over the text, whatever the text holds.
 *
 * Parentheses are matched: `$(git push origin main $(x))` gives `x` and `git push origin main $()`.
 * An inner substitution is a body of its own and leaves `$()` in the outer one, so the bodies
 * together are never longer than the text.
 *
 * A quote decides only whether a `)` closes the body. It never hides a `$(`, and a body without a
 * close runs to the end of the text: reading more can only refuse more. Pure.
 */
import { remembered } from "./install-gate-remembered.js";
import { quoteAfter } from "./install-gate-shell-chars.js";
import {
  shellBackticks,
  substitutesNothing,
  type BacktickSpan,
} from "./install-gate-shell-text.js";

/** One open substitution while scanning. */
interface Frame {
  start: number;
  /** The body so far, with inner substitutions replaced, up to `last`. */
  parts: string[];
  last: number;
  /** Open plain parentheses. */
  depth: number;
  /** Where `depth` first came back to 0. */
  zero: number;
  quote: string;
  /** The `depth` of each `case` without its `esac`: a `)` at that depth ends a pattern. */
  cases: number[];
}

export interface MaskedText {
  /** The text with each outermost substitution replaced. */
  masked: string;
  /** Each body, inner ones first, with inner substitutions replaced. Empty for arithmetic. */
  bodies: string[];
}

const newFrame = (start: number): Frame => ({
  start,
  parts: [],
  last: start,
  depth: 0,
  zero: -1,
  quote: "",
  cases: [],
});

/** Whether the `)` at `i` closes a plain parenthesis of the body, rather than the body. */
function closesParenthesis(frame: Frame, i: number): boolean {
  if (frame.cases.at(-1) === frame.depth) return true; // the pattern of a `case` clause
  if (frame.depth === 0) return false;
  if (--frame.depth === 0 && frame.zero < 0) frame.zero = i;
  return true;
}

/** Does a command start at `i`, in the substitution that starts at `from`? */
function startsCommand(text: string, i: number, from: number): boolean {
  let k = i - 1;
  while (k >= from && /[ \t]/.test(text[k]!)) k--;
  if (k < from || /[;|&(){\n]/.test(text[k]!)) return true;
  return (
    k < i - 1 && /(?:^|[\s;|&(])(?:then|do|else|!)$/.test(text.slice(Math.max(0, k - 4), k + 1))
  );
}

/** Follow `case … esac` in an unquoted text: its patterns end with a `)` that closes nothing. */
function followCase(text: string, i: number, frame: Frame): void {
  if (text[i] !== "c" && text[i] !== "e") return;
  const word = text.slice(i, i + 5);
  if (/^case\s$/.test(word) && startsCommand(text, i, frame.start)) frame.cases.push(frame.depth);
  const after = frame.cases.length > 0 && /^esac(?![\w-])/.test(word);
  if (after && startsCommand(text, i, frame.start)) frame.cases.pop();
}

/** Read one character inside a substitution: the next index, or -1 when it closes the body. */
function step(text: string, i: number, frame: Frame): number {
  const c = text[i]!;
  if (c === "\\" && frame.quote !== "'") return /[()'"\\]/.test(text[i + 1] ?? "") ? i + 2 : i + 1;
  if (frame.quote) {
    frame.quote = quoteAfter(frame.quote, text, i);
    return i + 1;
  }
  followCase(text, i, frame);
  if (c === ")") return closesParenthesis(frame, i) ? i + 1 : -1;
  if (c === "(") frame.depth++;
  frame.quote = quoteAfter("", text, i);
  return i + 1;
}

/**
 * Take every substitution out of `text`. `openers` are the characters that open one before a
 * `(`, and `placeholder` is what the body with that index and opener leaves behind.
 */
export function maskSubstitutions(
  text: string,
  openers: string,
  placeholder: (index: number, opener: string) => string,
): MaskedText {
  const bodies: string[] = [];
  const root = newFrame(0);
  const open: Frame[] = [root];
  const close = (end: number) => {
    const frame = open.pop()!;
    const body = frame.parts.join("") + text.slice(frame.last, end);
    // `$((1 + 2))` is arithmetic: the shell runs no command for it.
    const arithmetic = text[frame.start] === "(" && frame.zero === end - 1;
    const outer = open[open.length - 1]!;
    outer.parts.push(placeholder(bodies.length, text[frame.start - 2]!));
    outer.last = Math.min(end + 1, text.length);
    bodies.push(arithmetic ? "" : body);
  };
  let i = 0;
  while (i < text.length) {
    const frame = open[open.length - 1]!;
    if (text[i] === "(" && i > 0 && openers.includes(text[i - 1]!)) {
      frame.parts.push(text.slice(frame.last, i - 1));
      open.push(newFrame(++i));
      continue;
    }
    const next = frame === root ? i + 1 : step(text, i, frame);
    if (next < 0) close(i++);
    else i = next;
  }
  while (open.length > 1) close(text.length);
  return { masked: root.parts.join("") + text.slice(root.last), bodies };
}

/** One way to pair the backticks of a text, without overlap. */
export type Pairing = (text: string) => BacktickSpan[];

const spans = (text: string, pattern: RegExp): BacktickSpan[] =>
  [...text.matchAll(pattern)].map((m) => ({ text: m[1]!, index: m.index }));

const fromTheLeft: Pairing = (text) => spans(text, /`([^`]+)`/g);
const nearOnly: Pairing = (text) => spans(text, /`([^`]{1,2000})`/g);

/**
 * The ways to pair the backticks of `text`. Pairing from the left is right until a backtick is only
 * a character (`'\`'`, `` \` ``, one in a comment), which shifts every pair after it. So the pairs
 * that follow the shell's quotes are read as well, and those that skip a pair further apart than a
 * command usually is, for text whose quotes mislead (prose, another language). No start reads past
 * the next backtick, so each is linear.
 */
export function backtickPairings(text: string): Pairing[] {
  if (!text.includes("`")) return [];
  const all = fromTheLeft(text);
  const out = [fromTheLeft];
  if (all.some((span) => span.text.length > 2000)) out.push(nearOnly);
  const quoted = shellBackticks(text);
  if (quoted.length !== all.length || quoted.some((span, i) => span.index !== all[i]!.index))
    out.push(shellBackticks);
  return out;
}

/** The text between backticks and where each opens, in every pairing (`backtickPairings`), once each. */
export function backtickSpans(text: string): BacktickSpan[] {
  const spans = backtickPairings(text).flatMap((pair) => pair(text));
  return [...new Map(spans.map((span) => [`${span.index}:${span.text}`, span])).values()];
}

/** The text of each span between backticks (`backtickSpans`), once. */
export function backtickBodies(text: string): string[] {
  return [...new Set(backtickSpans(text).map((span) => span.text))];
}

/** Backtick bodies that hold an escape, unescaped as the shell does before it runs them. */
function unescapedBacktickBodies(text: string): string[] {
  const out: string[] = [];
  for (let open = text.indexOf("`"); open >= 0;) {
    let end = open + 1;
    while (end < text.length && text[end] !== "`") end += text[end] === "\\" ? 2 : 1;
    if (end >= text.length) break;
    const body = text.slice(open + 1, end);
    if (body.includes("\\")) out.push(body.replace(/\\([\\`$])/g, "$1"));
    open = text.indexOf("`", end + 1);
  }
  return out;
}

function bodiesOf(text: string, openers: string): string[] {
  const out = text.includes("(") ? maskSubstitutions(text, openers, () => "$()").bodies : [];
  if (text.includes("`")) out.push(...backtickBodies(text), ...unescapedBacktickBodies(text));
  return [...new Set(out)].filter(Boolean); // the same body twice says nothing new
}

/**
 * The commands a shell runs inside `$(…)`, `<(…)`, `>(…)` and backticks in `text`. Inside backticks
 * the shell unescapes `` \` ``, `\$` and `\\` first, which is how a nested substitution is written
 * (`` echo `echo \`npm i x\`` ``), so such a body is also returned unescaped. Reading more can
 * only block more; the one text not read is what `substitutesNothing` shows to be data.
 */
export const substitutionBodies = remembered((text) =>
  /[(`]/.test(text) && !substitutesNothing(text) ? bodiesOf(text, "$<>") : [],
);

/** The commands an expanding here-document runs: its quotes and `<(…)` are only characters. */
export function expansionBodies(text: string): string[] {
  return bodiesOf(text, "$");
}
