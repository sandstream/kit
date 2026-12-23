import { quoteAfter, walkUnquoted } from "./install-gate-shell-chars.js";
import { shellCommandPipelines, shellCommands } from "./install-gate-shell-commands.js";

/** Text kept by `remembered`, in characters, before it starts over. */
const MAX_REMEMBERED = 4_000_000;

/**
 * `split`, answering the same text from memory: each of the gate's readers splits the same command
 * or script again. Pure, so an answer never goes stale; a caller gets an array of its own.
 */
function remembered<T>(split: (text: string) => T[]): (text: string) => T[] {
  const known = new Map<string, T[]>();
  let size = 0;
  return (text) => {
    let parts = known.get(text);
    if (!parts) {
      parts = split(text);
      size += text.length;
      if (size > MAX_REMEMBERED) {
        known.clear();
        size = text.length;
      }
      known.set(text, parts);
    }
    return [...parts];
  };
}

/**
 * Split into words without expansion or execution. Raw words retain quotes for redirection handling
 * and preserve empty quoted arguments.
 */
export const shellWords = remembered((text) => {
  const words: string[] = [];
  let start = 0;
  walkUnquoted(text, (i) => {
    if (!/\s/.test(text[i]!)) return -1;
    if (i > start) words.push(text.slice(start, i));
    start = i + 1;
    return start;
  });
  if (start < text.length) words.push(text.slice(start));
  return words.filter((word) => !/^(?:\\\n)+$/.test(word));
});

/**
 * Remove shell redirects before matching package operands.
 * A bare redirect consumes its following target. Quoted operands stay in the token list.
 */
const REDIRECT_OP_RE = /^\d*(>>?|<{1,2})(&\d*)?$/; // > >> < << 2> 2>> >& 2>&1 1>&2
const REDIRECT_WITH_TARGET_RE = /^(\d*(>>?|<{1,2})|&>{1,2})(\/|\.|\w|~|-|"|')/; // >/dev/null 2>file &>log <input
export function stripRedirections(tokens: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === "&>" || tok === "&>>" || REDIRECT_OP_RE.test(tok)) {
      // `2>&1` / `1>&2` name their target inside the token. Every other bare
      // operator (`>`, `2>`, `<`, `>&`, `&>`) takes the NEXT token as its file
      // target.
      const selfContained = /&\d+$/.test(tok);
      if (!selfContained) i++;
      continue;
    }
    if (REDIRECT_WITH_TARGET_RE.test(tok)) continue; // operator and target in one token
    out.push(tok);
  }
  return out;
}

/** `\n`, `\x67` and the like in `$'…'`. */
const ANSI_ESCAPE = /^\\(?:x([\da-f]{1,2})|u([\da-f]{1,4})|U([\da-f]{1,8})|([0-7]{1,3})|([\s\S]))/i;
const ANSI_LETTERS: Record<string, string> = {
  ...{ n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v" },
};

/** What the escape at `i` of a `$'…'` stands for, and its length. */
function ansiEscape(word: string, i: number): [string, number] {
  const m = ANSI_ESCAPE.exec(word.slice(i, i + 10));
  if (!m) return ["\\", 1];
  const code = Number.parseInt(m[1] ?? m[2] ?? m[3] ?? "", 16);
  const point = m[4] === undefined ? code : Number.parseInt(m[4], 8) & 0xff;
  if (Number.isNaN(point)) return [ANSI_LETTERS[m[5]!] ?? m[5]!, m[0].length];
  return [point > 0x10ffff ? "" : String.fromCodePoint(point), m[0].length];
}

/** What stands for the backslash at `i` in `quote`, and how many characters it takes. */
function escapeAt(word: string, i: number, quote: string): [string, number] {
  if (quote === "$'") return ansiEscape(word, i);
  const next = word[i + 1];
  if (next === undefined || quote === "'") return ["\\", 1];
  if (quote && !'\\$"`\n'.includes(next)) return ["\\", 1];
  return [next === "\n" ? "" : next, 2];
}

/**
 * Apply literal shell quote removal. Single quotes preserve every character inside them; in
 * `$'…'` escapes are read, so `$'\x67it'` is `git`.
 */
export function shellWordValue(word: string): string {
  let value = "";
  let quote = "";
  for (let i = 0; i < word.length; i++) {
    const char = word[i]!;
    if (char === "\\") {
      const [text, length] = escapeAt(word, i, quote);
      value += text;
      i += length - 1;
      continue;
    }
    const after = quoteAfter(quote, word, i);
    const opensDollar = char === "$" && !quote && /['"]/.test(word[i + 1] ?? "");
    if (after === quote && !opensDollar) value += char;
    quote = after;
  }
  return value;
}

const pipelines = remembered((text) =>
  shellCommandPipelines(text).map((stages) => stages.map((command) => command.text)),
);
/** Each pipeline's stages, as text. `a | b && c` is `[["a ", " b "], [" c"]]`. */
export const shellPipelines = (text: string): string[][] => pipelines(text).map((s) => [...s]);

/** Every command, pipes split too. Redirections such as 2>&1 and &>file do not separate commands. */
export const shellSegments = remembered((text) => shellCommands(text).map((c) => c.text));

export { substitutionBodies } from "./install-gate-substitutions.js";

/** Where the shell word that starts at `start` ends: the next whitespace outside quotes. */
function wordEnd(text: string, start: number): number {
  let quote = "";
  for (let i = start; i < text.length; i++) {
    const char = text[i]!;
    if (char === "\\" && quote !== "'") i++;
    else if (!quote && /\s/.test(char)) return i;
    else quote = quoteAfter(quote, text, i);
  }
  return text.length;
}

/** The value of the whole shell word that starts at `start`: `'a '\''b'` is one word, `a 'b`. */
export function wordValueAt(text: string, start: number): string {
  return shellWordValue(text.slice(start, wordEnd(text, start)));
}
