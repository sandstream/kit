/**
 * The commands of a shell text, in order: where each one starts and ends, through the shell's own
 * control flow.
 *
 * Every reader of `gate-bash` takes a command apart here (`shellSegments` and `shellPipelines` in
 * `install-gate-words`), so what is found here is found by all of them. `case x in x) git push
 * --force;; esac` and `if curl … | sh; then` used to pass: `x) git` and `if` were read as the
 * command. Now a command starts after a keyword (`if`, `then`, `do`, `!`, …), after `(` and `{`,
 * after the head of a function, and after the pattern of a `case` clause. The keyword, the opener
 * and the pattern are left out: they run nothing, and `vercel)` is a word to match, not a deploy.
 *
 * A keyword is one only where a command can start and when it is not quoted: `echo case x in` and
 * `git log --grep do` are ordinary words. A pattern is left out only when it is one as the shell
 * reads it, single words between `|` up to a `)`; anything else stays in the text and is read.
 * Substitutions inside a pattern or a subject are read by `substitutionBodies`, from the full text.
 *
 * One pass, with a bounded look ahead at `case`, `((` and `coproc`. Pure.
 */

/** One command, and whether its output is piped into the next. */
export interface ShellCommand {
  text: string;
  piped: boolean;
  /** The subshells that open before it and close after it: a `cd` in one ends with it. */
  opens: number;
  closes: number;
}

/** What the scanner does at one character: end the command there, or leave its start out. */
interface Cut {
  /** The text so far is a command of its own; otherwise it is dropped. */
  keep: boolean;
  piped?: boolean;
  /** Where the word or `)` starts that ends a group here. */
  closer?: number;
  /** The next command starts in a subshell, or the last one ended it. */
  subshell?: boolean;
  /** Where the text so far ends, when that is before the cut. */
  end?: number;
  /** Where the next command starts. */
  next: number;
}

/** Words that stand before a command. `time` does too, unless it has options of its own. */
const KEYWORDS = new Set([
  "if",
  "then",
  "else",
  "elif",
  "do",
  "while",
  "until",
  "!",
  "coproc",
  "time",
]);
/** Words that end a group. A redirect or a pipe after one takes the output of what is inside. */
const CLOSERS = new Set(["}", "fi", "done", "esac"]);
/** What ends a word, unquoted. */
const DELIMITERS = new Set(" \t\n\r\v\f;|&()<>");
/** How far a `case` head, a pattern or an arithmetic command is looked for. */
const MAX_AHEAD = 2_000;
/** `((i + 1))`, and in a `for` also `((i = 0; i < 3; i++))`. */
const ARITHMETIC = /\(\([^;'"]{0,500}?\)\)/y;
const FOR_ARITHMETIC = /\(\([^'"]{0,500}?\)\)/y;
const COPROC_NAME = /\s+[A-Za-z_]\w*\s+(?=[{(])/y;

export function quoteAfter(quote: string, char: string): string {
  if (char === quote) return "";
  return !quote && (char === "'" || char === '"') ? char : quote;
}

/** Quotes and operators inside a shell comment have no syntax. Leave the newline for the caller. */
function commentEnd(text: string, i: number): number {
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
    const after = quoteAfter(quote, text[i]!);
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

const matchesAt = (pattern: RegExp, text: string, at: number): number => {
  pattern.lastIndex = at;
  return pattern.test(text) ? pattern.lastIndex : -1;
};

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

/** The `{` or `(` after `f()` or `function f`. A function nothing calls is read too. */
function opensFunction(text: string, i: number): boolean {
  const before = lastBefore(text, i);
  const called = text[before] === ")" && text[lastBefore(text, before)] === "(";
  return called || namesFunction(text, before);
}

/** The end of the word at `from`: quotes, `$(…)` and `@(…)` belong to it. -1 when it does not end. */
function wordEnd(text: string, from: number): number {
  const limit = Math.min(text.length, from + MAX_AHEAD);
  let quote = "";
  let depth = 0;
  for (let i = from; i < limit; i++) {
    const char = text[i]!;
    if (char === "\\" && quote !== "'") i++;
    else if (quote || char === "'" || char === '"') quote = quoteAfter(quote, char);
    else if (char === "(") depth++;
    else if (depth > 0) depth -= Number(char === ")");
    else if (DELIMITERS.has(char)) return i;
  }
  return -1;
}

/** The index after spaces, newlines and comments. */
function skipBlank(text: string, from: number): number {
  let i = from;
  while (i < text.length) {
    if (text[i] === "#") i = commentEnd(text, i) + 1;
    else if (/\s/.test(text[i]!)) i++;
    else break;
  }
  return i;
}

/** The end of `<subject> in` after the `case` that ends at `from`, or -1. */
function caseHead(text: string, from: number): number {
  const subject = skipBlank(text, from);
  const end = wordEnd(text, subject);
  if (end <= subject) return -1;
  const word = skipBlank(text, end);
  return word > end && /^in\s$/.test(text.slice(word, word + 3)) ? word + 2 : -1;
}

/** Where the command of a clause starts whose pattern starts at `from`, or -1 without a pattern. */
function clauseStart(text: string, from: number): number {
  let i = skipBlank(text, from);
  if (/^esac(?![\w-])/.test(text.slice(i, i + 5))) return -1;
  if (text[i] === "(") i = skipBlank(text, i + 1);
  for (const limit = i + MAX_AHEAD; i < limit;) {
    const end = wordEnd(text, i);
    if (end <= i) return -1;
    i = skipBlank(text, end);
    if (text[i] === ")") return i + 1;
    if (text[i] !== "|") return -1;
    i = skipBlank(text, i + 1);
  }
  return -1;
}

/** Follows one text and says at each unquoted character whether a command starts or ends there. */
class Scanner {
  /** No word of the current command has been read. */
  private fresh = true;
  /** The first word of the current command. */
  private head = "";
  /** Where the current word starts. */
  private word = 0;
  /** The delimiter after the `in` of a `case`, where its first pattern follows. */
  private patternAt = -1;
  /** The last `)` of an arithmetic command, or -1. */
  private arithmeticEnd = -1;
  /** Each open `(`: true for a subshell, false when it belongs to a word. */
  private readonly open: boolean[] = [];

  constructor(private readonly text: string) {}

  at(i: number): Cut | null {
    const char = this.text[i]!;
    if (char === "{" && this.opensGroup(i)) return this.start(i + 1, !this.fresh);
    if (!DELIMITERS.has(char)) return null;
    const from = this.word;
    this.word = i + 1;
    const word = this.text.slice(from, i);
    const cut = this.endsWord(word, from, i);
    if (cut) return cut;
    if (char === "(") return this.opens(i, word);
    if (char === ")") return this.closes(i);
    return this.operator(char, i);
  }

  /** What the word that ends at `i` says: a pattern follows, a group ends, or a command starts. */
  private endsWord(word: string, from: number, i: number): Cut | null {
    if (i === this.patternAt) return this.start(this.afterPattern(i + 1), true);
    if (word && this.fresh) {
      if (CLOSERS.has(word)) return this.ends(from, i, false);
      const start = KEYWORDS.has(word) ? this.afterKeyword(word, i) : -1;
      if (start >= 0) return { ...this.start(start, true), end: from };
      this.fresh = false;
      this.head = word;
      if (word === "case") this.patternAt = caseHead(this.text, i);
    }
    this.fresh ||= word === "]]"; // `if [[ … ]] then`
    return null;
  }

  /** The next command starts at `next`. */
  private start(next: number, keep: boolean, piped = false): Cut {
    this.fresh = true;
    this.word = next;
    return { keep, piped, next };
  }

  private opensGroup(i: number): boolean {
    if (!/\s/.test(this.text[i + 1] ?? "")) return false;
    return (this.fresh && this.word === i) || opensFunction(this.text, i);
  }

  /** Where the command after the keyword that ends at `i` starts, or -1 when it is none. */
  private afterKeyword(word: string, i: number): number {
    if (word === "time" && this.text[skipBlank(this.text, i)] === "-") return -1;
    if (word === "coproc") return Math.max(i, matchesAt(COPROC_NAME, this.text, i));
    return i;
  }

  /** A group ends before `next`. A redirect, an operator, or a keyword (`if (a) then`) follows. */
  private ends(closer: number, next: number, keep: boolean): Cut {
    return { ...this.start(next, keep), closer };
  }

  /** Where the command after a pattern at `from` starts, or `from` when no pattern stands there. */
  private afterPattern(from: number): number {
    const start = clauseStart(this.text, from);
    return start < 0 ? from : start;
  }

  /** The end of the `((…))` command at `i`, or -1. Looked for once in a run of `(`. */
  private arithmeticFrom(i: number, own: boolean): number {
    if (this.text[i - 1] === "(" || this.text[i + 1] !== "(") return -1;
    if (own) return matchesAt(ARITHMETIC, this.text, i);
    return this.head === "for" ? matchesAt(FOR_ARITHMETIC, this.text, i) : -1;
  }

  private opens(i: number, word: string): Cut | null {
    const own = this.fresh && word === "" && !/[$<>=]/.test(this.text[i - 1] ?? "");
    const arithmetic = this.arithmeticFrom(i, own);
    if (arithmetic > 0) this.arithmeticEnd = arithmetic - 1;
    const subshell = own && arithmetic < 0;
    const body = !own && opensFunction(this.text, i);
    this.open.push(subshell || body);
    if (subshell || body) return { ...this.start(i + 1, body), subshell: true };
    this.fresh = false;
    return null;
  }

  private closes(i: number): Cut | null {
    if (this.open.pop()) return { ...this.ends(i, i + 1, true), subshell: true };
    this.fresh = i === this.arithmeticEnd;
    return null;
  }

  private operator(char: string, i: number): Cut | null {
    const [before, after] = [this.text[i - 1], this.text[i + 1]];
    if (char === "\n") return this.start(i + 1, true);
    if (char === ";") {
      const end = /^;;?&?/.exec(this.text.slice(i, i + 3))![0].length;
      return this.start(end > 1 ? this.afterPattern(i + end) : i + 1, true);
    }
    if (char === "|") {
      if (after === "|") return this.start(i + 2, true);
      return this.start(after === "&" ? i + 2 : i + 1, true, true);
    }
    if (char !== "&" || before === ">" || after === ">") return null;
    return this.start(i + 1, true);
  }
}

/** Collects the commands the scanner cuts out of a text. */
class Commands {
  readonly all: ShellCommand[] = [];
  private start = 0;
  /** The closer of the group that ended right before `start`, or -1. */
  private closer = -1;
  /** Subshells that opened since the last command. */
  private opened = 0;

  constructor(private readonly text: string) {}

  /** End the command at `i`; returns where the next one starts. */
  cut(cut: Cut, i: number): number {
    // `} <<EOF` on a line of its own: the group's commands are not in this text.
    if (cut.closer !== undefined && !cut.keep && this.all.length === 0) return i + 1;
    const text = this.text.slice(this.start, cut.end ?? i);
    if (cut.keep && (cut.end === undefined || text.trim())) this.add(text, cut.piped === true);
    if (cut.subshell) this.nest(cut.closer !== undefined);
    this.closer = cut.closer ?? -1;
    this.start = cut.next;
    return cut.next;
  }

  /** The rest, when an open quote or a last `\\` took the newline that ends the text. */
  finish(length: number): void {
    if (this.start < length) this.cut({ keep: true, next: length }, length);
  }

  private nest(closes: boolean): void {
    if (!closes) this.opened++;
    else if (this.opened > 0) this.opened--;
    else if (this.all.length > 0) this.all.at(-1)!.closes++;
  }

  /**
   * A pipe after a group takes the output of its last command. A redirect there makes a command of
   * its own (`} > f`, `done < <(x)`), headed by the closer: it is not part of the last command.
   */
  private add(text: string, piped: boolean): void {
    const last = this.closer < 0 ? undefined : this.all.at(-1);
    if (last && piped) last.piped = true;
    if (last && !text.trim()) return;
    if (!text) return;
    const own = last ? this.text.slice(this.closer, this.start) + text : text;
    this.all.push({ text: own, piped, opens: this.opened, closes: 0 });
    this.opened = 0;
  }
}

/** The commands of `text`. An empty one is left out. */
export function shellCommands(text: string): ShellCommand[] {
  const full = `${text}\n`; // the last command ends too
  const scanner = new Scanner(full);
  const commands = new Commands(full);
  walkUnquoted(full, (i) => {
    const cut = scanner.at(i);
    return cut ? commands.cut(cut, i) : -1;
  });
  commands.finish(text.length);
  return commands.all;
}

/** The same commands, by pipeline. */
export function shellCommandPipelines(text: string): ShellCommand[][] {
  const out: ShellCommand[][] = [];
  let piped = false;
  for (const command of shellCommands(text)) {
    if (piped) out.at(-1)!.push(command);
    else out.push([command]);
    piped = command.piped;
  }
  return out;
}
