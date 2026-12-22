/** Split literal shell text without expansion or execution. Keep quoted and escaped delimiters. */
function splitUnquoted(text: string, boundary: (text: string, index: number) => boolean): string[] {
  const parts: string[] = [];
  let start = 0;
  let quote = "";
  let wordStart = true;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    const comment = quote || !wordStart ? -1 : commentEnd(text, i);
    if (comment >= 0) {
      i = comment;
      continue;
    }
    if (char === "\\" && quote !== "'" && i + 1 < text.length) {
      wordStart &&= text[i + 1] === "\n";
      i++;
      continue;
    }
    const nextQuote = quoteAfter(quote, char);
    if (nextQuote !== quote) {
      quote = nextQuote;
      wordStart = false;
      continue;
    }
    wordStart = !quote && /[\s;|&()<>]/.test(char);
    if (!quote && boundary(text, i)) {
      if (i > start) parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  if (start < text.length) parts.push(text.slice(start));
  return parts;
}

/** Quotes and operators inside a shell comment have no syntax. Leave the newline for the caller. */
function commentEnd(text: string, i: number): number {
  if (text[i] !== "#") return -1;
  const end = text.indexOf("\n", i);
  return end < 0 ? text.length : end - 1;
}

function quoteAfter(quote: string, char: string): string {
  if (char === quote) return "";
  return !quote && (char === "'" || char === '"') ? char : quote;
}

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

/** Raw words retain quotes for redirection handling and preserve empty quoted arguments. */
export const shellWords = remembered((text) =>
  splitUnquoted(text, (value, i) => /\s/.test(value[i])).filter(
    (word) => !/^(?:\\\n)+$/.test(word),
  ),
);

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

/** Apply literal shell quote removal. Single quotes preserve every character inside them. */
export function shellWordValue(word: string): string {
  let value = "";
  let quote = "";
  for (let i = 0; i < word.length; i++) {
    const char = word[i];
    if (char === quote) {
      quote = "";
      continue;
    }
    if (!quote && (char === "'" || char === '"')) {
      quote = char;
      continue;
    }
    const next = word[i + 1];
    if (removesEscape(char, next, quote)) {
      if (next !== "\n") value += next;
      i++;
    } else value += char;
  }
  return value;
}

function removesEscape(char: string, next: string | undefined, quote: string): boolean {
  if (char !== "\\" || next === undefined || quote === "'") return false;
  return !quote || '\\$"`\n'.includes(next);
}

/** The index of the last character before `i` that is no space or tab, or -1. */
function lastBefore(text: string, i: number): number {
  let k = i - 1;
  while (k >= 0 && (text[k] === " " || text[k] === "\t")) k--;
  return k;
}

/** Does `function <name>` end at `end`? */
function namesFunction(text: string, end: number): boolean {
  let from = end;
  while (from >= 0 && !/[\s;|&(){}'"]/.test(text[from]!)) from--;
  const keyword = from === end ? -1 : lastBefore(text, from + 1);
  return (
    keyword < from &&
    /(?:^|[\s;|&(){}])function$/.test(text.slice(Math.max(0, keyword - 8), keyword + 1))
  );
}

/**
 * The `{` or `(` that opens the body of a function, or a `{ …; }` group, where a command starts.
 * `f(){ git push; }` is one line, but its body is read as the commands on lines of their own are.
 * A function nothing calls is read too: kit does not decide whether a call comes.
 */
function opensBody(text: string, i: number): boolean {
  const char = text[i];
  if (char !== "(" && !(char === "{" && /\s/.test(text[i + 1] ?? ""))) return false;
  const before = lastBefore(text, i);
  if (char === "{" && (before < 0 || ";|&\n({)".includes(text[before]!))) return true;
  // `f() (…)`: a subshell as the body. Any other `(` belongs to its word (`$(…)`, `a=(…)`).
  if (char === "(" && text[before] === ")") return text[lastBefore(text, before)] === "(";
  return namesFunction(text, before);
}

/** A list separator: `;`, a newline, `&`, `&&` or `||`. A single `|` (and `|&`) is a pipe. */
function listBoundary(text: string, i: number): boolean {
  const char = text[i];
  if (char === ";" || char === "\n" || opensBody(text, i)) return true;
  if (char === "|") return text[i - 1] === "|" || text[i + 1] === "|";
  return char === "&" && !/[>|]/.test(text[i - 1] ?? "") && text[i + 1] !== ">";
}

/** Each pipeline's stages, as text. `a | b && c` is `[["a ", " b "], [" c"]]`. */
const pipelines = remembered((text) =>
  splitUnquoted(text, listBoundary).map((pipeline) =>
    splitUnquoted(pipeline, (value, i) => value[i] === "|").map((s) => s.replace(/^&/, "")),
  ),
);
export const shellPipelines = (text: string): string[][] => pipelines(text).map((s) => [...s]);

/** Shell redirections such as 2>&1 and &>file do not separate commands. */
export const shellSegments = remembered((text) =>
  splitUnquoted(text, (value, i) => {
    if (/^[;|\n]$/.test(value[i]) || opensBody(value, i)) return true;
    return value[i] === "&" && value[i - 1] !== ">" && value[i + 1] !== ">";
  }),
);

export { substitutionBodies } from "./install-gate-substitutions.js";

/** Where the shell word that starts at `start` ends: the next whitespace outside quotes. */
function wordEnd(text: string, start: number): number {
  let quote = "";
  for (let i = start; i < text.length; i++) {
    const char = text[i]!;
    if (char === "\\" && quote !== "'") i++;
    else if (!quote && /\s/.test(char)) return i;
    else quote = quoteAfter(quote, char);
  }
  return text.length;
}

/** The value of the whole shell word that starts at `start`: `'a '\''b'` is one word, `a 'b`. */
export function wordValueAt(text: string, start: number): string {
  return shellWordValue(text.slice(start, wordEnd(text, start)));
}
