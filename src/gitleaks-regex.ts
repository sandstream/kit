/**
 * Go RE2 regexes from gitleaks' rule file, rewritten for JavaScript's `RegExp` on kit's engine
 * floor (Node 22, which has no RegExp modifiers).
 *
 * Used by `scripts/gitleaks-rules.mjs` when it generates `src/gitleaks-rules.json`, never at scan
 * time: the data file holds the rewritten source and flags. Only mechanical rewrites, each with the
 * same meaning in both engines:
 *
 *   - a leading `(?i)`, `(?s)` or `(?m)` becomes a JS flag, and so does a `(?i:…)` group that
 *     holds the whole pattern but its `^` and `$` (gitleaks' global allowlist has one);
 *   - `(?P<name>` becomes `(?<name>`;
 *   - `\z` and `\A` become lookarounds that hold only at the end and start of the input;
 *   - `\s` and `\S` become Go's ASCII whitespace class `[\t\n\f\r ]` (JS's `\s` also takes `\v`,
 *     NBSP and the Unicode spaces);
 *   - `.` without the `s` flag becomes `[^\n]` (JS's `.` also refuses `\r`, U+2028 and U+2029);
 *   - a POSIX class such as `[:alnum:]` inside brackets becomes its ASCII range;
 *   - a `]` first in a class, which Go reads as a literal, is escaped.
 *
 * Anything else that Go reads differently from JS is refused with the reason, never guessed: a
 * mid-pattern or scoped flag group (`(?i)` after the start, `(?i:…)`, `(?-i:…)`), `(?U)`, `\Q…\E`,
 * `\p{…}`, `\x{…}`, `\C`, `\Z` and octal escapes. A refused regex drops its rule from the data file
 * (the generator lists it), so a rule ships only when it means the same thing on Node 22.
 */

type GoRegexTranslation = { source: string; flags: string; limits: string[] } | { dropped: string };

/** Go's `\s`: RE2 syntax, "whitespace (== [\t\n\f\r ])". */
const GO_SPACE = "\\t\\n\\f\\r ";

/** RE2's ASCII classes; `[:space:]` there is `[\t\n\v\f\r ]`. */
const POSIX_CLASSES: Record<string, string> = {
  alnum: "0-9A-Za-z",
  alpha: "A-Za-z",
  ascii: "\\x00-\\x7F",
  blank: "\\t ",
  digit: "0-9",
  lower: "a-z",
  space: "\\t\\n\\v\\f\\r ",
  upper: "A-Z",
  word: "0-9A-Za-z_",
  xdigit: "0-9A-Fa-f",
};

const LEADING_FLAGS = /^\(\?([a-zA-Z]+)\)/;

interface State {
  out: string;
  limits: string[];
  dotAll: boolean;
}

/** Go escapes JavaScript reads differently, refused. */
function refusedEscape(src: string, i: number, inClass: boolean): string | undefined {
  const c = src[i + 1];
  if ("QECpPZ".includes(c) || (inClass && (c === "z" || c === "A"))) return `the Go escape \\${c}`;
  if (c === "x" && src[i + 2] === "{") return "the Go escape \\x{…}";
  if (/[0-9]/.test(c)) return `the octal or back-reference escape \\${c}`;
  return undefined;
}

/** The JavaScript for Go's `\s`, `\S`, `\z` and `\A`, or undefined to copy the escape. */
function rewrittenEscape(c: string, inClass: boolean, st: State): string | undefined {
  if (c === "s") return inClass ? GO_SPACE : `[${GO_SPACE}]`;
  if (c === "S" && !inClass) return `[^${GO_SPACE}]`;
  if (c === "S") st.limits.push("\\S inside a character class keeps JavaScript's wider whitespace");
  if (c === "z" && !inClass) return "(?![\\s\\S])";
  if (c === "A" && !inClass) return "(?<![\\s\\S])";
  return undefined;
}

/** One escape at `src[i]` (the backslash). Returns the next index, or a refusal. */
function escape(src: string, i: number, inClass: boolean, st: State): number | string {
  const c = src[i + 1];
  if (c === undefined) return "a trailing backslash";
  const refused = refusedEscape(src, i, inClass);
  if (refused) return refused;
  st.out += rewrittenEscape(c, inClass, st) ?? `\\${c}`;
  return i + 2;
}

/** The bracket expression starting at `src[i]` (`[`). Returns the index after its `]`. */
function charClass(src: string, i: number, st: State): number | string {
  let j = i + 1;
  st.out += "[";
  if (src[j] === "^") {
    st.out += "^";
    j++;
  }
  if (src[j] === "]") {
    st.out += "\\]";
    j++;
  }
  while (j < src.length && src[j] !== "]") {
    if (src[j] === "\\") {
      const next = escape(src, j, true, st);
      if (typeof next === "string") return next;
      j = next;
    } else if (src[j] === "[" && src[j + 1] === ":") {
      const end = src.indexOf(":]", j + 2);
      const name = end < 0 ? "" : src.slice(j + 2, end);
      const range = POSIX_CLASSES[name];
      if (!range) return `the POSIX class [:${name || "?"}:]`;
      st.out += range;
      j = end + 2;
    } else if (src[j] === "[") {
      st.out += "\\[";
      j++;
    } else {
      st.out += src[j];
      j++;
    }
  }
  if (src[j] !== "]") return "an unterminated character class";
  st.out += "]";
  return j + 1;
}

/** A `(` at `src[i]`. Returns the next index, or a refusal. */
function group(src: string, i: number, st: State): number | string {
  if (src[i + 1] !== "?") {
    st.out += "(";
    return i + 1;
  }
  const rest = src.slice(i + 2);
  if (rest.startsWith(":")) {
    st.out += "(?:";
    return i + 3;
  }
  if (rest.startsWith("P<")) {
    st.out += "(?<";
    return i + 4;
  }
  if (/^<[A-Za-z]/.test(rest)) {
    st.out += "(?<";
    return i + 3;
  }
  const flags = /^-?[a-zA-Z]+(?:-[a-zA-Z]*)?[:)]/.exec(rest);
  if (flags) return `the scoped flag group (?${flags[0]}, which Node 22's RegExp does not have`;
  return `the group syntax (?${rest.slice(0, 2)}`;
}

/** The index of the `)` closing the group that opens at `src[open]`, or -1. */
function groupEnd(src: string, open: number): number {
  let depth = 0;
  let inClass = false;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") i++;
    else if (inClass) inClass = c !== "]";
    else if (c === "[") {
      inClass = true;
      if (src[i + 1] === "^") i++;
      if (src[i + 1] === "]") i++;
    } else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return i;
  }
  return -1;
}

/** `^(?i:…)$` → `^(?:…)$` with the `i` flag, when the group spans everything but the anchors. */
function wholeScope(src: string): string | undefined {
  const caret = src.startsWith("^") ? 1 : 0;
  if (!src.startsWith("(?i:", caret)) return undefined;
  const end = groupEnd(src, caret);
  const tail = src.slice(end + 1);
  if (end < 0 || (tail !== "" && tail !== "$")) return undefined;
  return `${src.slice(0, caret)}(?:${src.slice(caret + 4, end)})${tail}`;
}

/** Rewrites one gitleaks (Go RE2) regex for JavaScript, or says why it cannot. */
export function translateGoRegex(goSource: string): GoRegexTranslation {
  let src = goSource;
  let flags = "";
  const lead = LEADING_FLAGS.exec(src);
  if (lead) {
    for (const f of lead[1]) {
      if (!"ims".includes(f)) return { dropped: `the leading flag (?${f})` };
      if (!flags.includes(f)) flags += f;
    }
    src = src.slice(lead[0].length);
  }
  const scoped = wholeScope(src);
  if (scoped !== undefined) {
    src = scoped;
    if (!flags.includes("i")) flags += "i";
  }
  const st: State = { out: "", limits: [], dotAll: flags.includes("s") };
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    let next: number | string;
    if (c === "\\") next = escape(src, i, false, st);
    else if (c === "[") next = charClass(src, i, st);
    else if (c === "(") next = group(src, i, st);
    else {
      st.out += c === "." && !st.dotAll ? "[^\\n]" : c;
      next = i + 1;
    }
    if (typeof next === "string") return { dropped: next };
    i = next;
  }
  try {
    new RegExp(st.out, flags);
  } catch (error) {
    return { dropped: `does not compile: ${(error as Error).message}` };
  }
  return { source: st.out, flags, limits: [...new Set(st.limits)] };
}
