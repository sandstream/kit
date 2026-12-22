/**
 * The simple commands of a shell script, each with where it stands: in which function, branch, loop
 * or subshell, and what joins it to the command before and after it.
 *
 * The gate's other readers split a script into words and lose this. `install-gate-script-temp` needs
 * it to tell whether an assignment is sure to have run before a write. So this reader gives up
 * (null) on anything it does not follow to the end, and its caller then changes nothing.
 *
 * Read without execution. Pure.
 */

/** A group of commands: the script itself, a function body, a branch, a loop body, `( )` or `{ }`. */
export interface Block {
  kind: "script" | "function" | "branch" | "loop" | "group";
  /** The word that ends it. */
  end: string;
  parent: Block | null;
}

/** A word as written, and where it starts. `op` is the redirection before it (`>`, `<<`). */
export interface Word {
  text: string;
  at: number;
  op: string;
}

export interface Command {
  words: Word[];
  block: Block;
  /** The operator before and after it: `&&`, `||`, `|`, `&` or `;` (also for a new line). */
  before: string;
  after: string;
}

/** A function: its name, and where its definition starts and ends. */
export interface FunctionText {
  name: string;
  from: number;
  to: number;
}

/** A script's commands and functions, and its text with the comments blanked. */
export interface ScriptText {
  commands: Command[];
  functions: FunctionText[];
  blank: string;
}

/** Thrown inside, null outside: the text is not one this reader follows. */
class Unread extends Error {}

const OPERATOR = /&&|\|\||;;&|;;|;&|\|&|[;&|]/y;
const REDIRECT = /\d*(?:&>>|&>|<<<|<<-|<<|<>|<&|>>|>\||>&|<(?!\()|>(?!\())/y;
const OPENS: Record<string, [Block["kind"], end: string]> = {
  if: ["branch", "fi"],
  while: ["loop", "done"],
  until: ["loop", "done"],
  for: ["loop", "done"],
  select: ["loop", "done"],
  case: ["branch", "esac"],
  "{": ["group", "}"],
};
const CLOSES = new Set(["fi", "done", "esac", "}"]);
/** Each starts a new branch of the `if` it stands in. */
const BRANCHES = new Set(["then", "elif", "else"]);
/** Substitutions inside substitutions: more is not a script a person wrote. */
const MAX_NESTED = 30;
/** Stands for `case` until its `in` is read. */
const CASE = "\0case";
/** Stands for `for`, so the name after it is no keyword (`for case in …`). */
const FOR = "\0for";
const ASSIGNS = /^[A-Za-z_]\w*\+?=/;

class Reader {
  readonly commands: Command[] = [];
  readonly functions: FunctionText[] = [];
  /** Where its comments are. */
  readonly comments: [from: number, to: number][] = [];
  private block: Block = { kind: "script", end: "", parent: null };
  private words: Word[] = [];
  private before = ";";
  private op = "";
  private named: Omit<FunctionText, "to"> | null = null; // a function whose body comes next
  private readonly bodies = new Map<Block, Omit<FunctionText, "to">>();
  private pattern = false; // between `in` or `;;` and the `)` of a case branch
  private documents: { word: string; tabs: boolean }[] = [];

  constructor(
    private readonly text: string,
    private i: number,
    private readonly depth: number,
  ) {
    if (depth > MAX_NESTED) throw new Unread();
  }

  /** Read to the end, or in a substitution to the `)` that ends it. Gives where it stopped. */
  run(): number {
    const inside = this.depth > 0;
    while (this.i < this.text.length && !(inside && this.last())) this.next();
    if (inside !== this.i < this.text.length) throw new Unread();
    this.end(";");
    if (this.block.parent || this.documents.length > 0) throw new Unread();
    return this.i;
  }

  private last(): boolean {
    return this.text[this.i] === ")" && !this.block.parent && !this.pattern;
  }

  /** The end of the substitution whose commands start at `from`. */
  private substitution(from: number): number {
    const inner = new Reader(this.text, from, this.depth + 1);
    const end = inner.run() + 1;
    this.comments.push(...inner.comments);
    return end;
  }

  private match(re: RegExp): string | null {
    re.lastIndex = this.i;
    return re.exec(this.text)?.[0] ?? null;
  }

  private next(): void {
    const c = this.text[this.i]!;
    if (c === "\n") return this.line();
    if (/\s/.test(c)) return void this.i++;
    if (c === "\\" && /^\r?\n/.test(this.text.slice(this.i + 1, this.i + 3))) {
      this.i = this.text.indexOf("\n", this.i) + 1;
      return;
    }
    if (c === "#") return this.comment();
    const redirect = this.match(REDIRECT);
    if (redirect !== null) return this.redirect(redirect);
    if (c === "(" || c === ")") return this.parenthesis(c);
    const operator = this.match(OPERATOR);
    if (operator !== null) return this.operator(operator);
    this.word();
  }

  private comment(): void {
    const end = this.text.indexOf("\n", this.i);
    const to = end < 0 ? this.text.length : end;
    this.comments.push([this.i, to]);
    this.i = to;
  }

  private redirect(op: string): void {
    if (this.op) throw new Unread();
    this.op = op.replace(/^\d+/, "");
    this.i += op.length;
  }

  private operator(op: string): void {
    this.i += op.length;
    if (/^;[;&]/.test(op)) {
      this.end(";");
      this.pattern = true;
    } else this.end(op === "|&" ? "|" : op);
  }

  /** The end of a line, and the here-documents it opened. */
  private line(): void {
    this.i++;
    if (this.words.length > 0) this.end(";");
    for (const { word, tabs } of this.documents.splice(0)) {
      for (let closed = false; !closed;) {
        if (this.i >= this.text.length) throw new Unread();
        const end = (this.text.indexOf("\n", this.i) + 1 || this.text.length + 1) - 1;
        const line = this.text.slice(this.i, end);
        closed = (tabs ? line.replace(/^\t+/, "") : line) === word;
        this.i = end + 1;
      }
    }
  }

  private end(after: string): void {
    if (this.op) throw new Unread();
    if (this.words.length > 0) this.push(after);
    this.before = after;
  }

  private push(after: string): void {
    const { words, block, before } = this;
    if (words[0]?.text === CASE) throw new Unread(); // `case x` with its `in` on another line
    this.commands.push({ words, block, before, after });
    this.words = [];
  }

  private open(kind: Block["kind"], end: string): void {
    // An empty command stands for the group in its parent, so what joins it to the rest is kept.
    this.push("");
    this.block = { kind: this.named ? "function" : kind, end, parent: this.block };
    if (this.named) this.bodies.set(this.block, this.named);
    this.named = null;
    this.before = ";";
  }

  private close(end: string): void {
    this.end(";");
    if (!this.block.parent || this.block.end !== end) throw new Unread();
    const body = this.bodies.get(this.block);
    if (body) this.functions.push({ ...body, to: this.i });
    this.block = this.block.parent;
  }

  private parenthesis(c: string): void {
    this.i++;
    if (this.pattern) {
      if (c === ")") this.branch();
      return;
    }
    if (c === ")") return this.close(c);
    if (this.starts() || this.words[0]!.text === FOR)
      return this.text[this.i] === "(" ? this.arithmetic() : this.open("group", ")");
    const empty = /^\s*\)/.exec(this.text.slice(this.i, this.i + 100));
    if (!empty || this.words.length > 1) throw new Unread();
    this.i += empty[0].length;
    this.named = { name: this.words[0]!.text, from: this.words[0]!.at };
    this.words = [];
  }

  /** Does a command start here, with nothing or a `!` before it? */
  private starts(): boolean {
    return this.words.every((w, i) => i === 0 && w.text === "!");
  }

  /** `(( … ))` as one word. */
  private arithmetic(): void {
    const at = this.i - 1;
    this.i = this.balanced(this.i, "(", ")");
    if (this.text[this.i++] !== ")") throw new Unread();
    this.words.push({ text: this.text.slice(at, this.i), at, op: "" });
  }

  /** The next branch of a `case` or an `if`: it may run or not, apart from the one before. */
  private branch(): void {
    const { kind, end, parent } = this.block;
    if (kind !== "branch") throw new Unread();
    this.pattern = false;
    this.words = [];
    this.before = ";";
    this.block = { kind, end, parent };
  }

  private word(): void {
    const at = this.i;
    while (this.i < this.text.length && !/[\s;&|()<>]/.test(this.text[this.i]!)) this.piece(at);
    if (this.i === at) this.piece(at); // `<(` and `>(`
    const text = this.text.slice(at, this.i);
    if (this.op) return this.target(text, at);
    if (this.pattern) {
      if (text === "esac") this.leave();
      return;
    }
    if (this.starts() && this.keyword(text)) return;
    this.words.push({ text, at, op: "" });
    this.header(text);
  }

  private leave(): void {
    this.pattern = false;
    this.words = [];
    this.close("esac");
  }

  private target(text: string, at: number): void {
    if (/^<<-?$/.test(this.op))
      this.documents.push({ word: text.replace(/['"\\]/g, ""), tabs: this.op === "<<-" });
    this.words.push({ text, at, op: this.op });
    this.op = "";
  }

  /** `function name {` and `case word in`, whose end is not an operator. */
  private header(text: string): void {
    const first = this.words[0]!.text;
    if (first === "function" && this.words.length === 2) {
      this.named = { name: text, from: this.words[0]!.at };
      this.words = [];
      const parentheses = /^\s*\(\s*\)/.exec(this.text.slice(this.i, this.i + 100));
      this.i += parentheses?.[0].length ?? 0;
    } else if (this.block.kind === "branch" && first === CASE && text === "in") {
      this.words = [];
      this.pattern = true;
    }
  }

  /** A word that opens, parts or closes a block where a command starts. */
  private keyword(text: string): boolean {
    if (text === "[[") return this.test();
    if (CLOSES.has(text)) this.close(text);
    else if (BRANCHES.has(text)) this.branch();
    else if (Object.hasOwn(OPENS, text)) {
      this.open(...OPENS[text]!);
      const waits = text === "case" ? CASE : /^(?:for|select)$/.test(text) ? FOR : null;
      if (waits) this.words.push({ text: waits, at: this.i, op: "" });
    } else return text === "do" || text === "time";
    return true;
  }

  /** `[[ … ]]` as one word: `&&`, `<` and `(` mean something else in it. */
  private test(): boolean {
    const at = this.i;
    while (!/^\s\]\](?![^\s;&|)])/.test(this.text.slice(this.i, this.i + 4))) this.piece(at);
    this.i += 3;
    this.words.push({ text: this.text.slice(at - 2, this.i), at: at - 2, op: "" });
    return true;
  }

  /** One character of a word, or a quoted text, an expansion or an array as a whole. */
  private piece(at: number): void {
    if (this.i >= this.text.length) throw new Unread();
    const array = this.text[this.i] === "=" && this.text[this.i + 1] === "(";
    if (array && ASSIGNS.test(this.text.slice(at, this.i + 1)))
      this.i = this.substitution(this.i + 2);
    else this.i = this.unit(this.i);
  }

  /** Where the character, quoted text or expansion at `i` ends. */
  private unit(i: number): number {
    const c = this.text[i]!;
    const next = this.text[i + 1];
    if (c === "\\") return i + 2;
    if (c === "'") return this.until(i, "'", this.text[i - 1] === "$");
    if (c === '"') return this.double(i + 1);
    if (c === "`") return this.until(i, "`", true);
    if (c === "$" && this.text.startsWith("((", i + 1)) return this.balanced(i + 1, "(", ")");
    if (/[$<>]/.test(c) && next === "(") return this.substitution(i + 2);
    return c === "$" && next === "{" ? this.balanced(i + 1, "{", "}") : i + 1;
  }

  private until(from: number, quote: string, escapes: boolean): number {
    for (let i = from + 1; i < this.text.length; i++) {
      if (escapes && this.text[i] === "\\") i++;
      else if (this.text[i] === quote) return i + 1;
    }
    throw new Unread();
  }

  private double(from: number): number {
    for (let i = from; i < this.text.length;) {
      if (this.text[i] === '"') return i + 1;
      i = this.text[i] === "'" ? i + 1 : this.unit(i);
    }
    throw new Unread();
  }

  /** The end of the group that `open` starts at `from`. */
  private balanced(from: number, open: string, close: string): number {
    let i = from + 1;
    for (let depth = 1; i < this.text.length;) {
      const c = this.text[i];
      if (c === close && --depth === 0) return this.followed(from, i + 1, open);
      if (c === open) depth++;
      i = c === open || c === close ? i + 1 : this.unit(i);
    }
    throw new Unread();
  }

  /** In `"${x:-it's}"` the quote is a character, in `${x#'a'}` it is not: give up on both. */
  private followed(from: number, to: number, open: string): number {
    const plain = this.text.slice(from, to).replace(/\\.|\$'(?:[^'\\]|\\.)*'/gs, "");
    if (open === "{" && plain.includes("'")) throw new Unread();
    return to;
  }
}

/** The commands of `text`, and `text` with its comments blanked; null when it cannot be followed. */
export function scriptCommands(text: string): ScriptText | null {
  try {
    const reader = new Reader(text, 0, 0);
    reader.run();
    let blank = "";
    for (const [from, to] of reader.comments.sort(([a], [b]) => a - b))
      blank += text.slice(blank.length, from) + " ".repeat(to - from);
    const { commands, functions } = reader;
    return { commands, functions, blank: blank + text.slice(blank.length) };
  } catch (error) {
    if (error instanceof Unread) return null;
    throw error;
  }
}

/** Is `inner` the block `outer`, or somewhere inside it? */
export function within(inner: Block, outer: Block): boolean {
  for (let b: Block | null = inner; b; b = b.parent) if (b === outer) return true;
  return false;
}
