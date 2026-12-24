/**
 * A script's text as `gate-bash` reads it: comments out, known variables in.
 *
 * The gate's rules were written for one command. A script says `cd "$ROOT"`, `cp a "$OUT/b"` and
 * `git push "$FLAGS"`, with the values set a few lines up, and explains itself in comments. The
 * shell skips a comment and expands a variable, so the gate does too: a comment never counts as a
 * command, a destination under `$ROOT` is a path the gate can judge, and `F=--force` followed by
 * `git push $F` is a force push. Lines keep their numbers.
 *
 * A variable is written in only when every value it was given is known and there is just one, and
 * that value is a plain word. Text in single quotes and here-documents is left as it is.
 *
 * Read without execution. Pure.
 */
import { quoteAfter } from "./install-gate-shell-chars.js";
import { scriptCommands } from "./install-gate-script-commands.js";

const HEREDOC = /<<(?!<)-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_]\w*))/g;
const PLAIN = /^[\w./@:+,=%-]+$/;

/** The end of the here-document bodies opened on `line`, which ends at `at`. */
function heredocsEnd(text: string, line: string, at: number, unclosed: Set<string>): number {
  let end = at;
  for (const m of line.matchAll(HEREDOC)) {
    const word = m[1] ?? m[2] ?? m[3] ?? "";
    if (unclosed.has(word)) return end;
    const close = new RegExp(`^[ \\t]*${word.replace(/[^\w]/g, "\\$&")}[ \\t\\r]*$`, "gm");
    close.lastIndex = end + 1;
    if (!close.exec(text)) {
      unclosed.add(word);
      return end;
    }
    end = close.lastIndex;
  }
  return end;
}

/** `$NAME` or `${NAME}` at `i`: the name and where it ends. */
function reference(text: string, i: number): { name: string; end: number } | null {
  const m = /^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))/.exec(text.slice(i, i + 1_000));
  return m ? { name: m[1] ?? m[2]!, end: i + m[0].length } : null;
}

const commentStarts = (text: string, i: number): boolean =>
  text[i] === "#" && (i === 0 || /[\s;|&()]/.test(text[i - 1]!));

/** Copies a script's text piece by piece, following its quotes and lines. */
class Copy {
  private out = "";
  private quote = "";
  private line = 0; // where the current line starts in `out`
  private i = 0;
  private readonly unclosed = new Set<string>(); // here-document words with no end below

  constructor(
    private readonly text: string,
    private readonly vars: ReadonlyMap<string, string[] | null>,
  ) {}

  run(): string {
    while (this.i < this.text.length)
      if (!this.variable() && !this.comment() && !this.newline()) this.character();
    return this.out;
  }

  private take(end: number): void {
    this.out += this.text.slice(this.i, end);
    this.i = end;
  }

  /** A variable with one plain value: the value. */
  private variable(): boolean {
    if (this.quote === "'" || this.text[this.i] !== "$") return false;
    const found = reference(this.text, this.i);
    const values = found ? this.vars.get(found.name) : undefined;
    if (!found || values?.length !== 1 || !PLAIN.test(values[0]!)) return false;
    this.out += values[0]!;
    this.i = found.end;
    return true;
  }

  private comment(): boolean {
    if (this.quote || !commentStarts(this.text, this.i)) return false;
    const end = this.text.indexOf("\n", this.i);
    this.i = end < 0 ? this.text.length : end;
    return true;
  }

  /** The end of a line, and the here-documents it opened, as they are. */
  private newline(): boolean {
    if (this.quote || this.text[this.i] !== "\n") return false;
    const end = heredocsEnd(this.text, this.out.slice(this.line), this.i, this.unclosed);
    this.take(Math.max(end, this.i + 1));
    this.line = this.out.length;
    return true;
  }

  private character(): void {
    const c = this.text[this.i]!;
    if (c === "\\" && this.quote !== "'") return this.take(this.i + 2);
    this.quote = quoteAfter(this.quote, this.text, this.i);
    this.take(this.i + 1);
  }
}

/** `text` without comments, with each variable in `vars` that has one plain value written in. */
export function plainScript(text: string, vars: ReadonlyMap<string, string[] | null>): string {
  return new Copy(text, vars).run();
}

/** With more functions than this, all are read as called. */
const MAX_FUNCTIONS = 500;
/** A name that `withoutUncalled` can count as one word. */
const NAME = /^[\w:.-]+$/;

/**
 * `text` with the functions blanked that nothing calls: no other word in `all`, the typed command
 * and every script it runs, is the function's name. A function only an uncalled one names goes too.
 * Lines keep their numbers. A script that cannot be followed to its end stays as it is.
 */
export function withoutUncalled(text: string, all: readonly string[]): string {
  const functions = (scriptCommands(text)?.functions ?? []).filter((f) => NAME.test(f.name));
  if (functions.length > MAX_FUNCTIONS) return text;
  const words = new Map<string, number>();
  const count = (part: string, by: number) => {
    for (const [word] of part.matchAll(/[\w:.-]+/g)) words.set(word, (words.get(word) ?? 0) + by);
  };
  for (const part of all) count(part, 1);
  let left = text;
  for (let gone = true; gone;) {
    gone = false;
    for (const f of functions.splice(0)) {
      const body = left.slice(f.from, f.to);
      const own = [...body.matchAll(/[\w:.-]+/g)].filter(([word]) => word === f.name).length;
      if ((words.get(f.name) ?? 0) > own) functions.push(f);
      else {
        gone = true;
        count(body, -1);
        left = left.slice(0, f.from) + body.replace(/[^\n]/g, " ") + left.slice(f.to);
      }
    }
  }
  return left;
}
