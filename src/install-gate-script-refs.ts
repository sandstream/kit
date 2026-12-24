/**
 * The script files a shell command runs: `bash x.sh`, `source x.sh`, `. x.sh`, `./x.sh`,
 * `bash < x.sh` and `cat x.sh | bash`, each with the path it names.
 *
 * The walk goes through the text in order, because what comes before a script decides which file
 * it is: `cd` moves the directory, an assignment gives a variable its value, and a write to the
 * script makes the file kit reads now a different one from the file the shell runs. It reads the
 * bodies of `sh -c`, `eval`, `trap` and substitutions, commands behind the wrappers the gate knows
 * and behind `xargs`, and commands inside `if`, loops, groups and function bodies, called or not.
 *
 * Only names a file; `install-gate-script-files` reads and gates it. Pure apart from the directory
 * names `install-gate-script-paths` reads.
 */
import { existsSync } from "node:fs";
import { shellCommandPipelines, type ShellCommand } from "./install-gate-shell-commands.js";
import { bin, SHELLS } from "./install-gate-hooks.js";
import { printedText } from "./install-gate-pipe-literal.js";
import { findExecClauses } from "./install-gate-find-exec.js";
import { expandWord, resolvePath, type Scope } from "./install-gate-script-paths.js";
import {
  bodiesIn,
  maskSubstitutions,
  unmask,
  withoutArrays,
  withoutCasePatterns,
  type Masked,
} from "./install-gate-script-subs.js";
import { plainScript } from "./install-gate-script-text.js";
import { fileChanges, type FileChange } from "./install-gate-script-writes.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import { shellWords, shellWordValue } from "./install-gate-words.js";

/** How a file is run: by a shell, in the current shell, by its own path, or on a shell's stdin. */
export type ScriptUse = "shell" | "source" | "direct" | "stdin";

/**
 * The files written up to a point, the last one first. A script that is started from there finds
 * them, so a script it runs in turn is read from the text the command gave it, not from the disk.
 */
export interface Written {
  change: FileChange;
  before: Written | null;
}

/** The last write to `path`, or to any file when kit cannot tell which, after `until`. */
export function lastWrite(written: Written | null, path: string, until: Written | null = null) {
  for (let w = written; w !== until && w !== null; w = w.before)
    if (w.change.path === path || w.change.path === null) return w.change;
  return null;
}

export interface ScriptRef {
  use: ScriptUse;
  /** The word as written, for the message. */
  word: string;
  /** The absolute path, or null when kit cannot tell which file it is. */
  path: string | null;
  /** The scope at the point it runs. */
  scope: Scope;
  /** What the same text did to this path, or to the whole tree, before running it. */
  changed: FileChange | null;
  /** `changed` is a write of an earlier text, one that led to this script. */
  earlier: boolean;
  /** Every file written before it runs, by this text and by the ones that led to it. */
  written: Written | null;
  /** The text tests that the file exists before it uses it (`[ -f x ] && . x`). */
  guarded: boolean;
  /** Nothing before it can have made a file outside the project (`QUIET`). */
  first: boolean;
}

const POSIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"]);
/** Is `name` a shell that reads a script file in a language the gate reads? */
export const isShellName = (name: string): boolean =>
  POSIX_SHELLS.has(name) || (name === "fish" && SHELLS.has(name));

const KEYWORDS = new Set(["if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"]);
const DIRECTORY = new Set(["cd", "pushd", "popd"]);
const TESTS = new Set(["[", "[[", "test"]);
const DECLARE = new Set(["export", "local", "readonly", "declare", "typeset"]);
/** Commands that give the variables they name a value kit does not see. */
const SETS = new Set(["read", "mapfile", "readarray", "getopts", "printf", "unset", "let"]);
const ASSIGNMENT = /^([A-Za-z_]\w*)(\+?)=([\s\S]*)$/;
const MAX_WALK = 6;
/** Commands that make no file, other than by a redirection, which is followed on its own. */
const QUIET = new Set(
  "set shopt cd pushd popd echo printf true : test [ [[ export local readonly declare typeset unset".split(
    " ",
  ),
);
/** The same for these with their first arguments. */
const QUIET_CALL =
  /^(?:conda (?:de)?activate|git (?:-c core\.fileMode=\w+ )?(?:status|show|diff|log|config|rev-parse|add|branch))(?: |$)/;
/** Code that can run again or later than where it stands. */
const RUNS_LATER = /\b(?:for|while|until|function|trap)\b|\(\s*\)\s*[{(]/;

const copyScope = (scope: Scope): Scope => ({ ...scope, vars: new Map(scope.vars) });

/** Where the walk is: the scope, the text's substitutions, and how deep it is nested. */
interface Place {
  scope: Scope;
  masked: Masked;
  depth: number;
}

/** One command's words, the files it reads, and the stage that pipes into it. */
interface Command {
  argv: string[];
  inputs: string[];
  before: string[];
}

class Walk {
  readonly refs: ScriptRef[] = [];
  private readonly guards = new Set<string>();
  private heredocs: string[];
  /** A command wrote a here-document that was not in the list. */
  private missed = false;
  /** Nothing before this point can have made a file outside the project. */
  private first: boolean;

  /** What this text and the ones that led to it wrote; `inherited` is the part it did not write. */
  private written: Written | null;

  constructor(
    heredocs: readonly string[],
    private readonly inherited: Written | null,
    private readonly begins: boolean,
  ) {
    this.first = begins;
    this.written = inherited;
    this.heredocs = [...heredocs];
  }

  /**
   * The first text again with its variables written in, so its here-documents are the same ones in
   * the same order. When it does not write exactly those, kit does not know which is which, and
   * what it writes stays unknown. A copy with every line (`complete`) starts from what was written
   * before the text; one with only some of them comes after all that the text wrote.
   */
  copy(text: string, scope: Scope, heredocs: readonly string[], complete: boolean): void {
    this.first = complete && this.begins;
    if (complete) this.written = this.inherited;
    const [refs, written] = [this.refs.length, this.written];
    this.heredocs = [...heredocs];
    this.missed = false;
    this.text(text, copyScope(scope), 0);
    if (!this.missed && this.heredocs.length === 0) return;
    this.refs.length = refs;
    this.written = written;
    this.heredocs = [];
    this.first = false;
    this.text(text, copyScope(scope), 0);
  }

  text(text: string, scope: Scope, depth: number): void {
    if (depth > MAX_WALK) return this.unknown("shell", "a command nested this deep", scope);
    const masked = maskSubstitutions(text);
    if (masked.unread) this.unknown("shell", "a command in an unclosed substitution", scope);
    masked.text = withoutCasePatterns(masked.text);
    const outer: (string | null)[] = [];
    for (const stages of shellCommandPipelines(withoutArrays(masked.text)))
      this.pipeline(stages.map(grouped), { scope, masked, depth }, outer);
  }

  /** Each stage of one pipeline; `outer` holds the directory outside each open subshell. */
  private pipeline(stages: Grouped[], at: Place, outer: (string | null)[]): void {
    const { scope, masked, depth } = at;
    stages.forEach(({ raw, opens, closes }, i) => {
      for (let k = 0; k < opens; k++) outer.push(scope.dir);
      const bodies = raw.flatMap((word) => bodiesIn(word, masked));
      for (const body of bodies) this.text(body, copyScope(scope), depth + 1);
      this.command(raw, stages[i - 1]?.raw ?? [], at);
      for (let k = 0; k < closes && outer.length > 0; k++) scope.dir = outer.pop()!;
    });
  }

  /** One command: assignments and wrappers off, then what it runs, reads or changes. */
  private command(raw: string[], before: string[], at: Place): void {
    let i = 0;
    while (i < raw.length && KEYWORDS.has(raw[i]!)) i++;
    if (raw[i] === "for") return this.loop(raw.slice(i + 1), at);
    i = this.assignments(raw, i, at);
    const { argv: words, inputs, outputs, appends } = redirections(raw.slice(i));
    const { length } = unwrapCommandWrappers(words.map(shellWordValue)).argv;
    const argv = words.slice(words.length - length);
    if (argv.length > 0) {
      this.run({ argv, inputs, before }, at);
      this.first &&= this.quiet(argv, at);
    }
    const writesText = raw.some((w) => /^<<(?!<)/.test(w)) && outputs.length > 0;
    const document = writesText ? (this.heredocs.shift() ?? null) : null;
    this.missed ||= writesText && document === null;
    const body = document === null ? this.printed(argv, at) : plainScript(document, at.scope.vars);
    const paths = (w: string) => this.values(w, at)?.map((v) => resolvePath(v, at.scope)) ?? [null];
    for (const change of fileChanges(argv, outputs, paths, body))
      this.write(appends ? this.added(change) : change);
  }

  /** Writing the same text again changes nothing: a script read before need not be read again. */
  private write(change: FileChange): void {
    const last = change.path === null ? null : lastWrite(this.written, change.path, this.inherited);
    const same = last?.path === change.path && last.body === change.body;
    if (same && last.added === change.added) return;
    this.written = { change, before: this.written };
  }

  /**
   * What changed `path` before this point. A write of an earlier text counts when it names the file:
   * after `git pull` or `tar x`, which may change any file, the file is read as it is.
   */
  private changed(path: string): Pick<ScriptRef, "changed" | "earlier"> {
    const own = lastWrite(this.written, path, this.inherited);
    if (own) return { changed: own, earlier: false };
    const change = lastWrite(this.inherited, path);
    return { changed: change?.path ? change : null, earlier: true };
  }

  /** Does `argv` make no file: a quiet command, or a `source` of a file that is not there? */
  private quiet(argv: string[], at: Place): boolean {
    const [head = "", ...args] = argv.map(shellWordValue);
    if (head !== "source" && head !== ".")
      return QUIET.has(head) || QUIET_CALL.test([head, ...args].join(" "));
    const paths = this.values(argv[1], at)?.map((v) => resolvePath(v, at.scope)) ?? [null];
    return paths.every((path) => path !== null && !existsSync(path));
  }

  /** What `echo` or `printf` writes, or null when a word of it is unknown. */
  private printed(argv: string[], at: Place): string | null {
    const values = argv.slice(1).map((w) => this.values(w, at));
    if (argv.length === 0 || !values.every((v) => v?.length === 1)) return null;
    const args = values.map((v) => v![0]!);
    const name = bin(shellWordValue(argv[0]!));
    return printedText(name, args)?.concat(name === "echo" && args[0] !== "-n" ? "\n" : "") ?? null;
  }

  /** `>>`: the text goes after what the command wrote to the file before, when kit knows that. */
  private added(change: FileChange): FileChange {
    const last = change.path === null ? null : lastWrite(this.written, change.path);
    if (change.path === null || change.body === null) return { ...change, body: null };
    if (typeof last?.body === "string") return { ...change, body: last.body + change.body };
    // The file as it was, and what is added to it; unknown once something else wrote it.
    const added = last === null ? "" : last.added;
    return { ...change, body: null, added: added === undefined ? added : added + change.body };
  }

  private values(raw: string | undefined, at: Place): string[] | null {
    return raw === undefined ? null : expandWord(raw, at.scope, at.masked);
  }

  /** `A=b cmd` and `A=b`: record a value the shell keeps; `BASH_ENV=x sh …` runs `x`. */
  private assignments(raw: string[], from: number, at: Place): number {
    let i = from;
    while (i < raw.length && ASSIGNMENT.test(raw[i]!)) i++;
    const kept = i === raw.length || DECLARE.has(raw[i]!);
    for (const word of raw.slice(from, kept ? raw.length : i)) {
      const [, name, more, value] = ASSIGNMENT.exec(word) ?? [];
      if (name === undefined) continue;
      if (kept) this.assign(name, more ? null : this.values(value, at), at.scope);
      else if (name === "BASH_ENV" || name === "ENV") this.ref("source", value!, at);
    }
    return i;
  }

  /** `read x`, `printf -v x`, `unset x`: from here on kit does not know `x`. */
  private forget(word: string, scope: Scope): void {
    const name = shellWordValue(word);
    if (scope.vars.has(name)) scope.vars.set(name, null);
  }

  private assign(name: string, next: string[] | null, scope: Scope): void {
    const old = scope.vars.get(name);
    const unknown = next === null || old === null;
    scope.vars.set(name, unknown ? null : [...new Set([...(old ?? []), ...next])]);
  }

  /** `for x in a b`: `x` has every value listed. */
  private loop(words: string[], at: Place): void {
    const [name, keyword, ...list] = words;
    if (name === undefined) return;
    const values = list.map((w) => this.values(w, at));
    const known = keyword === "in" && values.every((v) => v !== null);
    at.scope.vars.set(name, known ? values.flatMap((v) => v!) : null);
  }

  private run(command: Command, at: Place): void {
    const head = shellWordValue(command.argv[0]!);
    const name = bin(head);
    const args = command.argv.slice(1);
    if (SETS.has(name)) for (const word of args) this.forget(word, at.scope);
    if (DIRECTORY.has(name)) this.cd(name, args, at);
    else if (TESTS.has(name)) this.guard(args, at);
    else if (head === "source" || head === ".") this.sourced(args, at);
    else if (name === "eval") this.nested(args.join(" "), at);
    else if (name === "trap" && args.length > 1) this.nested(args[0]!, at);
    else if (name === "find") this.find(args, at);
    else if (name === "xargs") this.xargs(args, at);
    else if (isShellName(name)) this.shell(command, at);
    else this.direct(command.argv[0]!, at);
  }

  /** A string a shell runs, in the scope of `at`. */
  private nested(word: string, at: Place): void {
    this.text(shellWordValue(unmask(word, at.masked)), at.scope, at.depth + 1);
  }

  private cd(name: string, args: string[], at: Place): void {
    const { scope } = at;
    const target = args.find((a) => !/^-[A-Za-z@-]*$/.test(a) || a === "-");
    if (name === "popd" || target === "-") scope.dir = null;
    else if (target === undefined) scope.dir = name === "cd" ? scope.home : null;
    else {
      const values = this.values(target, at);
      scope.dir = values?.length === 1 ? resolvePath(values[0]!, scope) : null;
    }
  }

  private guard(args: string[], at: Place): void {
    for (let i = 0; i + 1 < args.length; i++) {
      if (!/^-[aefrsx]$/.test(args[i]!)) continue;
      for (const v of this.values(args[i + 1], at) ?? []) {
        const path = resolvePath(v, at.scope);
        if (path !== null) this.guards.add(path);
      }
    }
  }

  private sourced(args: string[], at: Place): void {
    const word = args[0] === "--" ? args[1] : args[0];
    if (word !== undefined) this.ref("source", word, at);
  }

  /** `find … -exec <cmd> \\;`: the commands `find` runs. */
  private find(args: string[], at: Place): void {
    const ended = args.map((a) => (shellWordValue(a) === ";" ? ";" : a));
    for (const argv of findExecClauses(ended)) this.run({ argv, inputs: [], before: [] }, at);
  }

  /** `xargs [options] <cmd>`: a shell with no script of its own runs the names xargs reads. */
  private xargs(args: string[], at: Place): void {
    let i = 0;
    while (i < args.length && args[i]!.startsWith("-")) i += /^-[dEILnPsa]$/.test(args[i]!) ? 2 : 1;
    const argv = args.slice(i);
    const name = bin(shellWordValue(argv[0] ?? ""));
    if (isShellName(name) && shellOptions(argv.slice(1)).kind === "stdin")
      this.unknown("shell", `xargs ${name}`, at.scope);
    else if (argv.length > 0) this.run({ argv, inputs: [], before: [] }, at);
  }

  private shell(command: Command, at: Place): void {
    const found = shellOptions(command.argv.slice(1));
    for (const file of found.startup) this.ref("source", file, at);
    // In `bash -c code name`, `$0` is `name`, not this script.
    const inner = { ...copyScope(at.scope), zero: null, self: null };
    if (found.kind === "code") this.nested(found.word, { ...at, scope: inner });
    if (found.kind === "file") this.ref("shell", found.word, at);
    if (found.kind !== "stdin") return;
    const files = command.inputs.length > 0 ? command.inputs.slice(-1) : catFiles(command.before);
    for (const file of files) this.ref("stdin", file, at);
  }

  /** A command named by its path. One kit cannot place counts only when it ends like a script. */
  private direct(word: string, at: Place): void {
    const values = this.values(word, at);
    if (values === null) {
      if (SCRIPT_NAME.test(shellWordValue(word))) this.ref("direct", word, at);
    } else if (values.some((v) => v.includes("/")) && /[/$\u0001]/.test(word)) {
      const placed = (v: string) => resolvePath(v, at.scope) !== null || SCRIPT_NAME.test(v);
      if (values.every(placed)) this.ref("direct", word, at);
    }
  }

  private unknown(use: ScriptUse, word: string, scope: Scope): void {
    const at = copyScope(scope);
    const { written } = this;
    const none = { changed: null, earlier: false, guarded: false, first: false };
    this.refs.push({ use, word, path: null, scope: at, written, ...none });
  }

  private ref(use: ScriptUse, raw: string, at: Place): void {
    const word = unmask(raw, at.masked);
    // `source <(cmd)`: another program's output, not a file (`install-gate-pipe-interp` reads it).
    if (/^[<>]\(/.test(word)) return;
    for (const value of this.values(raw, at) ?? [null]) {
      const path = value === null ? null : resolvePath(value, at.scope);
      if (path === null || word.includes("{}")) {
        this.unknown(use, word, at.scope);
        continue;
      }
      const guarded = this.guards.has(path);
      const scope = copyScope(at.scope);
      const { written, first } = this;
      this.refs.push({ use, word, path, scope, ...this.changed(path), written, guarded, first });
    }
  }
}

/** A file name a shell script has. */
export const SCRIPT_NAME = /\.(?:sh|bash|zsh|ksh|dash|command)$/;

/** A command's words without a function's head, and how many subshells open and close here. */
interface Grouped {
  raw: string[];
  opens: number;
  closes: number;
}

function grouped({ text, opens, closes }: ShellCommand): Grouped {
  const raw = [...shellWords(text)];
  if (raw[0] === "function") raw.splice(0, 2);
  while (/^(?:[\w:.-]+)?\(\)\{?$/.test(raw[0] ?? "")) raw.shift();
  return { raw: raw[0] === "case" ? raw.slice(raw.indexOf("in") + 1) : raw, opens, closes };
}

/** A command's words, and the files its redirections read and write, raw. */
interface Redirected {
  argv: string[];
  inputs: string[];
  outputs: string[];
  /** One of the writes is `>>`. */
  appends: boolean;
}

function redirections(raw: string[]): Redirected {
  const argv: string[] = [];
  const inputs: string[] = [];
  const outputs: string[] = [];
  let appends = false;
  for (let i = 0; i < raw.length; i++) {
    const m = /^(\d*|&)(<<<|<<-?|<>|<|>>|>\||>)(&?)([\s\S]*)$/.exec(raw[i]!);
    if (!m) {
      argv.push(raw[i]!);
      continue;
    }
    if (m[3]) continue; // `2>&1`
    const target = m[4] || raw[++i];
    if (target === undefined || m[2]!.startsWith("<<")) continue;
    if (m[2] === "<" && (m[1] === "" || m[1] === "0")) inputs.push(target);
    else if (m[2] !== "<") outputs.push(target);
    appends ||= m[2] === ">>";
  }
  return { argv, inputs, outputs, appends };
}

/** The files a `cat a b` stage writes into the pipe. */
function catFiles(stage: string[]): string[] {
  const { argv, inputs } = redirections(stage);
  if (bin(shellWordValue(argv[0] ?? "")) !== "cat") return [];
  const files = argv.slice(1).filter((a) => !a.startsWith("-"));
  return files.length > 0 ? files : inputs;
}

type ShellInput = { startup: string[] } & (
  { kind: "none" | "stdin" } | { kind: "code" | "file"; word: string }
);

/** What one shell option says: nothing runs, code or a file follows, or it takes the next word. */
function shellOption(a: string): "none" | "code" | "stdin" | "value" | "startup" | null {
  if (a === "--rcfile" || a === "--init-file") return "startup";
  if (a.startsWith("--")) return a === "--version" || a === "--help" ? "none" : null;
  if (a.startsWith("-") && a.includes("n")) return "none";
  if (a.startsWith("-") && a.includes("c")) return "code";
  if (/[oO]$/.test(a)) return "value";
  return a.startsWith("-") && a.includes("s") ? "stdin" : null;
}

const isOption = (a: string | undefined): boolean => a !== "--" && /^[-+]./.test(a ?? "");

/** How a shell's arguments say what it runs: `-c <code>`, a file, stdin, or nothing (`-n`). */
function shellOptions(args: string[]): ShellInput {
  const startup: string[] = [];
  let stdin = false;
  let i = 0;
  while (isOption(args[i])) {
    const says = shellOption(args[i]!);
    if (says === "none") return { kind: "none", startup };
    if (says === "code") return codeAfter(args, i, startup);
    if (says === "startup") startup.push(args[i + 1] ?? "");
    stdin ||= says === "stdin";
    i += TAKES_NEXT.has(says) ? 2 : 1;
  }
  const word = args[args[i] === "--" || args[i] === "-" ? i + 1 : i];
  return word === undefined || stdin ? { kind: "stdin", startup } : fileInput(word, startup);
}

const TAKES_NEXT = new Set<ReturnType<typeof shellOption>>(["value", "startup"]);
const fileInput = (word: string, startup: string[]): ShellInput => ({
  kind: "file",
  word,
  startup,
});

/** The code after `-c`, past any further options (`bash -c -e 'code'`). */
function codeAfter(args: string[], at: number, startup: string[]): ShellInput {
  let i = at + 1;
  while (i < args.length && /^[-+][A-Za-z]/.test(args[i]!)) i += /[oO]$/.test(args[i]!) ? 2 : 1;
  const word = args[i];
  return word === undefined ? { kind: "none", startup } : { kind: "code", word, startup };
}

/** What the first of the texts comes with. */
interface Given {
  /** The bodies of the here-documents it writes to a file, in order. */
  heredocs?: readonly string[];
  /** The same text with its variables written in (`install-gate-shell-vars`). */
  copies?: readonly string[];
  /** Nothing ran before it. */
  first?: boolean;
  /** What the texts that led here wrote. */
  before?: Written | null;
}

/** Each script file `texts` run, in order. `texts` share one scope and are read one after the other. */
export function scriptRefs(
  texts: readonly string[],
  scope: Scope,
  { heredocs = [], copies = [], first = false, before = null }: Given = {},
): ScriptRef[] {
  const begins = first && !RUNS_LATER.test(texts[0] ?? "");
  const walk = new Walk(heredocs, before, begins);
  texts.forEach((text, i) => walk.text(text, i === 0 ? scope : copyScope(scope), 0));
  const lines = (text = "") => text.split("\n").length;
  // A copy can hold only some of the lines, and then what ran before a command is not in it.
  for (const text of copies) walk.copy(text, scope, heredocs, lines(text) >= lines(texts[0]));
  return walk.refs;
}
