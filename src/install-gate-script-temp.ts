/**
 * `.env` files that a script writes in a temporary directory of its own.
 *
 * `d=$(mktemp -d); echo K=v > "$d/.env"` is how a test makes a fixture, and in a script file it gets
 * a notice instead of a refusal (the owner's decision, 2026-12-22). A typed command is refused as
 * before, and so is a `.env` anywhere else. Only the target of such a write changes here: it is
 * written as a path under `OWN_TEMP`, which `install-gate-exfil` knows. No other rule sees it.
 *
 * kit must be sure, so each of these leaves the write as it was, and refused:
 *   - The variable. Its name stands anywhere, in this script or one it sources, other than as
 *     `$name` or in an assignment from `mktemp -d`: `name=.`, `read name`, `unset name`,
 *     `for name in`, `eval "name=…"`.
 *   - The assignment. It may not have run before the write: it is in another function or branch, or
 *     after `&&` or `||`.
 *   - The directory. `mktemp` has a template or a `-p` outside the system's temporary directories,
 *     `TMPDIR` or `PATH` is set in the text, `TMPDIR` points into the project, or `mktemp` is redefined.
 *   - The path. It has `..`, or another variable.
 *   - A copy. A command may copy or move the file out of the directory: a `cp`, `mv`, `tar` or the
 *     like that names a variable, a glob or `/tmp`, and does not end in the directory.
 *   - A link. The text makes one (`ln`, `symlink`), which could lead back to the project.
 *   - Text kit cannot follow: `eval`, an alias, `export $(…)`, a sourced file it cannot read.
 *   - A `cd` into the directory that could fail and let the script go on: see `entered`.
 *
 * Read without execution. Pure apart from `TMPDIR` in kit's own environment.
 */
import { randomBytes } from "node:crypto";
import { isAbsolute, relative } from "node:path";
import { isEnvFile } from "./env-write-gate.js";
import { bin } from "./install-gate-hooks.js";
import {
  scriptCommands,
  within,
  type Block,
  type Command,
  type ScriptText,
  type Word,
} from "./install-gate-script-commands.js";

/** Stands for a script's own temporary directory. Random, so no script can write it itself. */
export const OWN_TEMP = `/tmp/kit-own-${randomBytes(8).toString("hex")}`;

const TEMP_ROOT = String.raw`(?:/tmp|/var/tmp|\$TMPDIR|\$\{TMPDIR\}|\$\{TMPDIR:-/tmp\})/?`;
const SUFFIX = String.raw`(?:/[\w@%+=:,-][\w.@%+=:,-]*|/\.[\w-][\w.-]*)*`;
const MKTEMP_D =
  String.raw`(?:/usr)?(?:/bin/)?mktemp((?:\s+(?:"[^"\n]*"|[^\s"'();&|<>` +
  "`" +
  String.raw`]+))+)(?:\s+2>\s*/dev/null)?\s*`;
const FROM_MKTEMP = [
  new RegExp(String.raw`^\$\(\s*${MKTEMP_D}\)(${SUFFIX})$`),
  new RegExp("^`\\s*" + MKTEMP_D + "`(" + SUFFIX + ")$"),
];
const UNDER_VARIABLE = new RegExp(String.raw`^\$(?:\{(\w+)\}|(\w+))(${SUFFIX})$`);
/** `${d:?}` stops the script when `d` is empty. */
const REQUIRED = /^(\$\{\w+):\?[\w ]*\}/;
const ASSIGNMENT = /^([A-Za-z_]\w*)=([\s\S]*)$/;
const DECLARES = new Set(["export", "local", "readonly", "declare", "typeset"]);
/** The shell sets these itself. */
const SHELL_OWN = /^(?:_|OLDPWD|PWD|REPLY|OPTARG|MAPFILE|COPROC|DIRSTACK|TMPDIR|HOME|BASH\w*)$/;
/** Text that can lead a path out of the directory, or make `mktemp` or `cd` mean something else. */
const UNSURE: readonly RegExp[] = [
  /(?:^|[\s;&|("'`])(?:ln|mklink)\s|symlink|\bmount\b.*bind|\bcp\s(?:[^\n;&|]*\s)?(?:-\w*s|--symbolic)/im,
  /(?<!\/bin)\/mktemp\b|\bhash\s+-p|\benable\s+-/,
  /\bshutil\b|\bcopyFile|\bcpSync\b|\brenameSync\b|\bos\.(?:rename|replace)\b/,
  /\b(?:mktemp|cd|exit|return|set)\s*\(\s*\)\s*[{(]|\bfunction\s+(?:mktemp|cd|exit|return|set)\b/,
];
/** Variables that decide which `mktemp` runs, and where it makes the directory. */
const DECIDES_MKTEMP = ["PATH", "TMPDIR", "BASH_ENV"];
/** Commands that set the variables their words name. */
const NAMES_VARIABLES = /^(?:export|declare|typeset|local|readonly|read|unset|mapfile|readarray)$/;

/** Can `command` set a variable, or run commands, that the script's text does not show? */
function hidden({ words }: Command): boolean {
  const plain = words.map((w) => w.text.replace(/["'\\]/g, ""));
  const named = plain.findIndex((w) => NAMES_VARIABLES.test(w));
  const from = named < 0 && plain[0] === "printf" ? plain.indexOf("-v") : named;
  if (from >= 0 && plain.some((w, i) => i > from && !words[i]!.op && /^[$`]/.test(w))) return true;
  return plain.some((w) => /^(?:eval|alias|DEBUG)$/.test(w));
}

const sources = ({ words }: Command): boolean => /^(?:source|\.)$/.test(words[0]?.text ?? "");

/** Can what `command` sets reach the block `to`? Not when it stands in a subshell `to` is not in. */
function reaches(command: Command, to: Block): boolean {
  for (let b: Block | null = command.block; b; b = b.parent)
    if (b.end === ")" && !within(to, b)) return false;
  return true;
}

/** More such assignments, or `.env` writes, than this in one script is not a fixture. */
const MAX_ASSIGNED = 40;
const MAX_WRITES = 200;
/** The blocks with such a write that are judged; the rest stay refused. */
const MAX_BLOCKS = 20;

/** One assignment of a temporary directory, or of a path under one, to a variable. */
interface Assigned {
  name: string;
  at: number;
  index: number;
  /** The variable whose path it extends; null when it comes from `mktemp` itself. */
  under: string | null;
}

/** Does `mktemp` with these arguments make a directory in a system temporary directory? */
function inTempRoot(args: string): boolean {
  const words = args
    .trim()
    .split(/\s+/)
    .map((w) => w.replace(/^"|"$/g, ""));
  const root = new RegExp(`^${TEMP_ROOT}$`);
  const template = new RegExp(`^${TEMP_ROOT}/?[\\w.-]+$`);
  let directory = false;
  let placed = false; // `-t` and `-p` put a plain template in a temporary directory
  const plain: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const word = words[i]!;
    if (/^(?:-[dq]*t?|--directory|--quiet|--tmpdir)$/.test(word)) {
      directory ||= /^-[a-z]*d|^--directory$/.test(word);
      placed ||= /t$|^--tmpdir$/.test(word);
    } else if (word === "-p" || word.startsWith("--tmpdir=")) {
      if (!root.test(word === "-p" ? (words[++i] ?? "") : word.slice(9))) return false;
      placed = true;
    } else plain.push(word);
  }
  const named = plain.every((w) => template.test(w) || (placed && /^[\w.-]+$/.test(w)));
  return directory && plain.length <= 1 && named && !plain.includes("..");
}

/** A word without the quotes around it or around the variable that starts it. */
function unquoted(word: string): string | null {
  const text = word
    .replace(/^"([^"]*)"$/, "$1")
    .replace(/^"(\$(?:\w+|\{\w+(?::\?[\w ]*)?\}))"/, "$1")
    .replace(REQUIRED, "$1}");
  return /["'\\]/.test(text) ? null : text;
}

/** What `value` extends: a new directory (null), a variable's path (its name), or neither. */
function source(value: string): { under: string | null } | undefined {
  const whole = value.replace(/^"([\s\S]*)"$/, "$1");
  const made = FROM_MKTEMP.map((re) => re.exec(whole)).find(Boolean);
  if (made) return inTempRoot(made[1]!) ? { under: null } : undefined;
  const text = unquoted(value);
  const found = text === null ? null : UNDER_VARIABLE.exec(text);
  return found ? { under: found[1] ?? found[2]! } : undefined;
}

/** The words of `command` that assign a variable the shell keeps. */
function assigning(command: Command): Word[] {
  const words = command.words.filter((w) => !w.op);
  const declares = DECLARES.has(words[0]?.text ?? "");
  const all = words.every((w) => ASSIGNMENT.test(w.text));
  return declares ? words.slice(1).filter((w) => ASSIGNMENT.test(w.text)) : all ? words : [];
}

const MOVERS = /(?:^|[^\w$./-])(?:cd|pushd|popd|source)\b/;
const JOINED = new Set(["&&", "||", "|"]);
/** Does `command` run whenever its block does, in the shell itself? */
const alwaysRuns = (command: Command): boolean =>
  !JOINED.has(command.before) && command.after !== "|" && command.after !== "&";

/** Programs that copy or move files; the first ones name their target last. */
const COPIES = /^(?:cp|mv|install|rsync|scp|ln)$/;
const ARCHIVES = /^(?:tar|dd|cpio|pax|zip|unzip|ditto)$/;
const NESTED_COPY = /(?:^|[\s;&|("'`])(?:cp|mv|rsync|scp|tar|dd|cpio|pax|ditto|install\s+-\w+)\s/;
const RUNS_NEXT = /^(?:sudo|env|command|exec|nice|time|xargs|-exec|-execdir|-I\S*)$/;
/** A path that cannot be the script's temporary directory. */
const ELSEWHERE = /^(?!\/(?:tmp|var|private)\b)[\w.@%+=:,/-]+$/;

/**
 * May `command` copy or move the `.env` out of the temporary directory, back to the project? No when
 * its target is in the directory (`inside`), or when every word is a fixed path elsewhere and the
 * script enters no directory kit does not know.
 */
function copiesOut(command: Command, inside: (word: Word) => boolean, enters: boolean): boolean {
  const { words } = command;
  if (words.some((w) => /\s/.test(w.text) && NESTED_COPY.test(w.text))) return true;
  const plain = words.map((w) => bin(w.text.replace(/["'\\]/g, "")));
  const at = plain.findIndex(
    (w, i) =>
      (COPIES.test(w) || ARCHIVES.test(w)) &&
      (w !== "install" || i === 0 || RUNS_NEXT.test(plain[i - 1]!)),
  );
  if (at < 0) return false;
  const rest = words.slice(at + 1);
  const operands = rest.filter((w) => !w.op && !w.text.startsWith("-"));
  const targeted = rest.some((w) => /^(?:-\w*t|--target)/.test(w.text));
  const target = operands[operands.length - 1];
  const last = target && { ...target, text: target.text.replace(/(?<=.)\/("?)$/, "$1") };
  const names = COPIES.test(plain[at]!) && !targeted && operands.length > 1;
  if (last && names && inside(last)) return false;
  const fixed = operands.length > 1 && words.every((w) => ELSEWHERE.test(w.text));
  return enters || targeted || !fixed;
}

/** Every mention of `name` that is not `$name` or `${name…}`, by where it stands. */
function mentions(blank: string, name: string): number[] {
  const out: number[] = [];
  for (const m of blank.matchAll(new RegExp(`(\\$\\{?|[\\w./-])?\\b${name}\\b(:?=)?`, "g"))) {
    const read = m[1]?.startsWith("$") && !(m[1] === "${" && m[2]);
    if (!read && !/^[./-]$/.test(m[1] ?? "")) out.push(m.index + (m[1]?.length ?? 0));
  }
  return out;
}

class Script {
  private readonly assigned: Assigned[] = [];
  /** The variables that hold such a path wherever they are set. */
  private readonly temp = new Set<string>();
  private readonly functions: Set<string>;

  constructor(
    private readonly commands: readonly Command[],
    private readonly blank: string,
  ) {
    const named = [...blank.matchAll(/(?<![\w:.-])([\w:.-]+)\s*\(\s*\)|\bfunction\s+([\w:.-]+)/g)];
    this.functions = new Set(named.map((m) => m[1] ?? m[2]!));
    commands.forEach((command, index) => {
      for (const word of assigning(command)) {
        const [, name, value] = ASSIGNMENT.exec(word.text)!;
        const from = source(value!);
        if (from) this.assigned.push({ name: name!, at: word.at, index, ...from });
      }
    });
    if (this.assigned.length > MAX_ASSIGNED) return;
    for (const { name } of this.assigned) if (this.onlyTemp(name)) this.temp.add(name);
    // `d=$PWD` counts as a path under `PWD`, so a name goes when what it extends is not such a path.
    for (let size = -1; size !== this.temp.size;) {
      size = this.temp.size;
      for (const a of this.assigned)
        if (a.under !== null && !this.set(a.under, a.index)) this.temp.delete(a.name);
    }
  }

  private onlyTemp(name: string): boolean {
    if (SHELL_OWN.test(name)) return false;
    const known = new Set(this.assigned.filter((a) => a.name === name).map((a) => a.at));
    return mentions(this.blank, name).every((at) => known.has(at) || this.harmless(name, at));
  }

  /** `export d`, `W="$W" cmd`, and `local d` right before its assignment, set no other value. */
  private harmless(name: string, at: number): boolean {
    if (this.blank.startsWith(`${name}="$${name}"`, at)) return true;
    const command = this.commands.find((c) => c.words.some((w) => w.at === at && w.text === name));
    const head = command?.words[0]?.text ?? "";
    if (!DECLARES.has(head)) return false;
    if (head === "export" || head === "readonly") return true;
    const next = this.blank.slice(at + name.length).search(new RegExp(`\\b${name}\\b`));
    return this.assigned.some((a) => a.name === name && a.at === at + name.length + next);
  }

  /** The last assignment of `name` that is sure to have run before the command at `index`. */
  private set(name: string, index: number, depth = 0): Assigned | undefined {
    if (!this.temp.has(name) || depth > 2) return undefined;
    const { block } = this.commands[index]!;
    const ran = this.assigned.filter((a) => {
      const by = this.commands[a.index]!;
      return a.name === name && a.index < index && alwaysRuns(by) && within(block, by.block);
    });
    const last = ran.pop();
    const known = last?.under ? this.set(last.under, last.index, depth + 1) : last;
    return known && last;
  }

  /** Does this script, or one of `sourced`, copy or move a file that may come from the directory? */
  copiesOut(sourced: readonly Command[]): boolean {
    const enters = [...this.commands, ...sourced].some(
      (c) => this.moves(c) && c.words.some((w) => /[$`]/.test(w.text)),
    );
    return (
      this.commands.some((c, i) => copiesOut(c, (w) => this.under(w, i) !== null, enters)) ||
      sourced.some((c) => copiesOut(c, () => false, enters))
    );
  }

  /** What set the variable that `word` starts with. */
  private setBy(word: Word, index: number): Assigned | undefined {
    const found = UNDER_VARIABLE.exec(unquoted(word.text) ?? "");
    return found ? this.set(found[1] ?? found[2]!, index) : undefined;
  }

  /** The path under the temporary directory that `word` names in the command at `index`, or null. */
  under(word: Word, index: number): string | null {
    const text = unquoted(word.text);
    const found = text === null ? null : UNDER_VARIABLE.exec(text);
    if (found) return this.set(found[1] ?? found[2]!, index) ? found[3]! : null;
    const plain = text !== null && new RegExp(`^${SUFFIX}$`).test(`/${text}`);
    return plain && this.entered(index) ? `/${text}` : null;
  }

  /**
   * Is the command at `index` sure to run in the temporary directory, after `cd "$d"`? A `cd` that
   * fails leaves the script in the project, so it counts only when the script then stops or skips
   * the command: `cd "$d" && …`, `cd "$d" || exit`, or `set -e` at the top level. `mktemp` must
   * stop the script too (or `cd "${d:?}"`), because `cd ""` succeeds. No other `cd`, `eval`, `source` or function of
   * the script may run in between.
   */
  private entered(index: number): boolean {
    const { block } = this.commands[index]!;
    let at = index - 1;
    while (at >= 0 && !this.moves(this.commands[at]!)) at--;
    const cd = this.commands[at];
    if (!cd || cd.words.length !== 2 || cd.words[0]!.text !== "cd") return false;
    const made = this.setBy(cd.words[1]!, at);
    if (made?.under !== null || !alwaysRuns(cd) || !within(block, cd.block)) return false;
    const required = REQUIRED.test(cd.words[1]!.text.replace(/^"/, ""));
    const full = required || this.stops(made.index, at); // `cd ""` succeeds, and stays in the project
    return full && this.sameRun(block, cd.block) && this.stops(at, index);
  }

  /** May `command` change the directory: a `cd`, text kit does not follow, or a function's call? */
  private moves(command: Command): boolean {
    if (/^"?\$/.test(command.words[0]?.text ?? "")) return true;
    return command.words.some(({ text }) => {
      const word = text.replace(/["'\\]/g, "");
      return word === "." || MOVERS.test(word) || this.functions.has(word);
    });
  }

  /** No function body between the two, and no loop that comes round again after a later `cd`. */
  private sameRun(inner: Block, outer: Block): boolean {
    for (let b = inner; b !== outer; b = b.parent!) {
      if (b.kind === "function") return false;
      const loop = b;
      if (b.kind === "loop" && this.commands.some((c) => within(c.block, loop) && this.moves(c)))
        return false;
    }
    return true;
  }

  /** When the command at `index` fails, is the one at `to` not reached? */
  private stops(index: number, to: number): boolean {
    const command = this.commands[index]!;
    const next = this.commands[index + 1]!;
    if (DECLARES.has(command.words[0]!.text)) return false; // `local d=$(…)` hides the failure
    if (command.after === "||") return this.leaves(next, command.block);
    if (command.after === "&&") {
      const chain = this.commands.slice(index + 1, to + 1);
      return chain.every((c) => c.block !== command.block || /^(?:&&|\|)$/.test(c.before));
    }
    const strict = (c: Command, i: number) =>
      i < index && c.block === command.block && alwaysRuns(c) && setsErrexit(c);
    const top = command.block.kind === "script";
    return top && !/\bset\s+\+/.test(this.blank) && this.commands.some(strict);
  }

  /** `|| exit`, or `|| return` in a function: outside one, `return` fails and the script goes on. */
  private leaves(next: Command, block: Block): boolean {
    let outer = block;
    while (outer.kind !== "function" && outer.parent) outer = outer.parent;
    const word = next.words[0]?.text;
    const stops = word === "exit" || (word === "return" && outer.kind === "function");
    return stops && next.block === block && !/^[|&]$/.test(next.after);
  }
}

const setsErrexit = ({ words }: Command): boolean =>
  words[0]?.text === "set" && /^-[a-z]*e/.test(words[1]?.text ?? "");

/** The words of `command` that a redirection or `tee` writes to. */
function written(command: Command): Word[] {
  const plain = command.words.filter((w) => !w.op);
  const teed = plain[0]?.text === "tee" ? plain.slice(1) : [];
  return [...command.words.filter((w) => /^&?>[>|]?$/.test(w.op)), ...teed];
}

/** kit's own `TMPDIR` points into the project, so `mktemp -d` does too. */
function tempInProject(dir: string | undefined): boolean {
  const temp = process.env.TMPDIR;
  if (!temp) return false;
  const from = dir === undefined ? ".." : relative(dir, temp);
  return !isAbsolute(temp) || !(from.startsWith("..") || isAbsolute(from));
}

/** The text of each script that is sourced, by the word that names it; null when kit cannot read it. */
export type Sourced = ReadonlyMap<string, readonly string[] | null>;

/** The words `text` sources by, or null when one of `commands` hides what it sets. */
const sourcedWords = (commands: readonly Command[]): string[] | null =>
  commands.some(hidden) ? null : commands.filter(sources).map((c) => c.words[1]?.text ?? "");

/** The texts that share a shell with the block `to` of `script`, or null when one is not known. */
function sharing(script: ScriptText, to: Block, sourced: Sourced): ScriptText[] | null {
  const out = [script];
  const seen = new Set<string>();
  for (const text of out) {
    const words = sourcedWords(text.commands.filter((c) => text !== script || reaches(c, to)));
    const fresh = words?.filter((word) => !seen.has(word) && seen.add(word));
    const texts = fresh?.flatMap((word) => sourced.get(word)?.map(scriptCommands) ?? [null]);
    if (!texts || texts.includes(null)) return null;
    out.push(...(texts as ScriptText[]));
  }
  return out;
}

/**
 * `text` with each `.env` it writes in its own temporary directory put under `OWN_TEMP`. `typed` is
 * the command that starts it, `sourced` the scripts that run in the same shell.
 */
export function markOwnTemp(
  text: string,
  { typed, sourced, dir }: { typed: string; sourced: Sourced; dir: string | undefined },
): string {
  if (!text.includes("mktemp") || !text.includes(".env") || tempInProject(dir)) return text;
  const read = scriptCommands(text);
  if (!read) return text;
  const writes = read.commands.flatMap((command, index) =>
    written(command)
      .filter((word) => isEnvFile(word.text.replace(/"/g, "")))
      .map((word) => ({ word, index, block: command.block })),
  );
  if (writes.length > MAX_WRITES) return text;
  const scripts = new Map<Block, Script | null>();
  const scriptFor = (block: Block): Script | null => {
    const texts = sharing(read, block, sourced);
    if (!texts) return null;
    const all = texts.map((t) => t.blank).join("\n");
    const known = `${all}\n${typed}`;
    if (UNSURE.some((re) => re.test(known))) return null;
    if (DECIDES_MKTEMP.some((name) => mentions(known, name).length > 0)) return null;
    const script = new Script(read.commands, all);
    return script.copiesOut(texts.slice(1).flatMap((t) => t.commands)) ? null : script;
  };
  let out = text;
  for (const { word, index, block } of writes.sort((a, b) => b.word.at - a.word.at)) {
    if (!scripts.has(block) && scripts.size < MAX_BLOCKS) scripts.set(block, scriptFor(block));
    const path = scripts.get(block)?.under(word, index) ?? null;
    if (path === null) continue;
    out = out.slice(0, word.at) + OWN_TEMP + path + out.slice(word.at + word.text.length);
  }
  return out;
}
