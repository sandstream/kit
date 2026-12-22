/**
 * The paths a word of a shell command can name, read without running anything.
 *
 * `bash "$DIR/build.sh"` names a file kit can read only when it knows `DIR`. The walk in
 * `install-gate-script-refs` records every value a command assigns, and this module expands a word
 * with them: quotes, `~`, `$NAME`, `${NAME:-default}`, `${NAME%/*}`, `$0`, `${BASH_SOURCE[0]}`,
 * globs, and the few substitutions scripts use to find their own directory (`$(dirname …)`,
 * `$(cd … && pwd)`, `$(pwd)`, `$(realpath …)`, `$(git rev-parse --show-toplevel)`).
 *
 * A variable holds every value it was given, because `[ -n "$x" ] && D=other` may or may not run.
 * Anything else, a positional argument or another program's output, is unknown: the word is then
 * null, never a guess. Reads directory names only (globs, the repository root).
 */
import { existsSync, readdirSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { bodyAt, maskSubstitutions, type Masked } from "./install-gate-script-subs.js";
import { shellPipelines, shellWords } from "./install-gate-words.js";

/** What a walk knows at one point of a command or a script. */
export interface Scope {
  /** The directory commands run in, or null once it is unknown. */
  dir: string | null;
  home: string;
  /** Every value each variable was given; null once one of them is unknown. */
  vars: Map<string, string[] | null>;
  /** The file being read (`BASH_SOURCE`) and the script that was started (`$0`). */
  self: string | null;
  zero: string | null;
}

/** What stands for the path `mktemp` prints. */
const MKTEMP = "/tmp/kit-mktemp";

/** More values than this is unknown: a cross product of globs must stay bounded. */
const MAX_VALUES = 64;

type Values = string[] | null;

const product = (left: Values, right: Values): Values =>
  left === null || right === null || left.length * right.length > MAX_VALUES
    ? null
    : left.flatMap((a) => right.map((b) => a + b));

const mapValues = (values: Values, f: (v: string) => string | null): Values => {
  const out = values?.map((v) => f(v)) ?? [null];
  return out.some((v) => v === null) ? null : (out as string[]);
};

/** A variable's values: assigned in the command, or one the shell itself keeps. */
function variable(name: string, scope: Scope): Values | undefined {
  if (scope.vars.has(name)) return scope.vars.get(name)!;
  if (name === "0") return scope.zero === null ? null : [scope.zero];
  if (name === "BASH_SOURCE") return scope.self === null ? null : [scope.self];
  if (name === "PWD") return scope.dir === null ? null : [scope.dir];
  return name === "HOME" ? [scope.home] : undefined;
}

/** `${…}`: a plain name, a default, or a directory or extension cut (`%/*`, `%`). */
function braced(inner: string, scope: Scope, masked: Masked): Values {
  const m = /^(\w+)(?:\[0\])?(?:(:?[-=])([\s\S]*)|(%\/\*|##\*\/))?$/.exec(inner);
  if (!m) return null;
  const known = variable(m[1]!, scope);
  if (m[4]) return mapValues(known ?? null, m[4] === "%/*" ? dirname : basename);
  if (known !== undefined || m[2] === undefined) return known ?? null;
  // Unset in the command. kit's own environment is the shell's best witness of an override.
  return process.env[m[1]!] ? null : expandWord(m[3]!, scope, masked);
}

/** The end of the `${` that starts at `i`, nested braces included. */
function braceEnd(word: string, i: number): number {
  let depth = 0;
  for (let k = i + 1; k < word.length; k++) {
    if (word[k] === "{") depth++;
    else if (word[k] === "}" && --depth === 0) return k;
  }
  return -1;
}

/** The value of the `$…` or placeholder at `i`, and where it ends. */
function dollar(
  word: string,
  i: number,
  scope: Scope,
  masked: Masked,
): { values: Values; end: number } {
  if (word[i + 1] === "{") {
    const end = braceEnd(word, i);
    if (end < 0) return { values: null, end: word.length };
    return { values: braced(word.slice(i + 2, end), scope, masked), end: end + 1 };
  }
  const name = /^(?:[A-Za-z_]\w*|\d|[@*#?$!-])/.exec(word.slice(i + 1))?.[0];
  if (name === undefined) return { values: ["$"], end: i + 1 };
  return { values: variable(name, scope) ?? null, end: i + 1 + name.length };
}

/** One unit of a word at `i`: a quoted or escaped character, an expansion, or itself. */
function unit(
  word: string,
  i: number,
  double: boolean,
  scope: Scope,
  masked: Masked,
): { values: Values; end: number; glob?: boolean } {
  const c = word[i]!;
  const sub = bodyAt(word, i, masked);
  if (sub) return { values: substituted(sub.body, scope), end: sub.end };
  if (c === "$") return dollar(word, i, scope, masked);
  if (c === "\\" && i + 1 < word.length) return { values: [word[i + 1]!], end: i + 2 };
  if (c === "'" && !double) {
    const end = word.indexOf("'", i + 1);
    return end < 0
      ? { values: null, end: word.length }
      : { values: [word.slice(i + 1, end)], end: end + 1 };
  }
  return { values: [c], end: i + 1, glob: !double && /[*?[]/.test(c) };
}

/** Every value `word` (raw, with placeholders) can have, or null when one is unknown. */
export function expandWord(word: string, scope: Scope, masked: Masked): Values {
  let out: Values = [""];
  let double = false;
  let glob = false;
  let i = 0;
  if (/^~(?:\/|$)/.test(word)) {
    out = [scope.home];
    i = 1;
  }
  while (i < word.length && out !== null) {
    if (word[i] === '"') {
      double = !double;
      i++;
      continue;
    }
    const next = unit(word, i, double, scope, masked);
    glob ||= next.glob === true;
    out = product(out, next.values);
    i = next.end;
  }
  return glob && out !== null ? globbed(out, scope) : out;
}

/** The files a pattern names; the pattern itself when there are none, as a shell leaves it. */
function globbed(patterns: string[], scope: Scope): Values {
  const out: string[] = [];
  for (const pattern of patterns) {
    const at = resolvePath(pattern, scope);
    if (at === null || /[*?[]/.test(dirname(at))) return null;
    const re = globRegExp(basename(at));
    let names: string[] = [];
    try {
      names = readdirSync(dirname(at)).filter((n) => re.test(n) && !n.startsWith("."));
    } catch {
      // No such directory: the shell leaves the pattern as it is.
    }
    out.push(...(names.length > 0 ? names.map((n) => join(dirname(at), n)) : [pattern]));
  }
  return out.length > MAX_VALUES ? null : out;
}

function globRegExp(pattern: string): RegExp {
  const body = pattern
    .replace(/[.+^${}()|\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  try {
    return new RegExp(`^${body}$`);
  } catch {
    return /^$/; // an unterminated `[`: no file has that name
  }
}

/** `path` as the shell opens it, or null when it depends on an unknown directory. */
export function resolvePath(path: string, scope: Scope): string | null {
  const from = resolve(scope.dir ?? "/", path);
  if (from.length > 4096) return null; // no file has such a path
  return scope.dir === null && resolve("/kit-a", path) !== resolve("/kit-b", path) ? null : from;
}

/** The value of a substitution kit knows without running it. */
function substituted(body: string, scope: Scope): Values {
  const masked = maskSubstitutions(body);
  const commands = shellPipelines(masked.text)
    .filter((stages) => stages.join("").trim() !== "")
    .map((stages) => (stages.length === 1 ? words(stages[0]!) : ["|"]));
  if (commands.length === 1) return oneCommand(commands[0]!, scope, masked);
  const [cd, pwd] = commands;
  if (commands.length !== 2 || cd?.[0] !== "cd" || pwd?.[0] !== "pwd") return null;
  const target = cd.slice(1).filter((w) => !/^-/.test(w));
  if (target.length !== 1) return null;
  return mapValues(expandWord(target[0]!, scope, masked), (v) => resolvePath(v, scope));
}

/** A command's words without its redirections. */
const words = (text: string): string[] =>
  shellWords(
    text.replace(/\s*(?:\d?>&\d|&?\d?>\s*\/dev\/null)/g, " ").replace(/^\s*CDPATH=\S*\s/, " "),
  );

/** Commands that turn one path into another. */
const PATH_COMMANDS: Record<string, (path: string, scope: Scope) => string | null> = {
  dirname: (path) => dirname(path),
  basename: (path) => basename(path),
  realpath: resolvePath,
  readlink: resolvePath,
  echo: (path) => path,
};

function oneCommand(argv: string[], scope: Scope, masked: Masked): Values {
  const name = argv[0] ?? "";
  if (name === "pwd") return scope.dir === null ? null : [scope.dir];
  if (name === "git") return gitRoot(argv.slice(1), scope, masked);
  if (name === "mktemp") return [MKTEMP]; // a new, empty path: never a file or folder that exists
  const operands = argv.slice(1).filter((w) => !w.startsWith("-"));
  if (!Object.hasOwn(PATH_COMMANDS, name) || operands.length !== 1) return null;
  return mapValues(expandWord(operands[0]!, scope, masked), (v) => PATH_COMMANDS[name]!(v, scope));
}

/** `git [-C dir] rev-parse --show-toplevel`: the nearest directory up that holds `.git`. */
function gitRoot(args: string[], scope: Scope, masked: Masked): Values {
  const at = args[0] === "-C" ? expandWord(args[1] ?? "", scope, masked) : [""];
  const rest = args[0] === "-C" ? args.slice(2) : args;
  if (rest.join(" ") !== "rev-parse --show-toplevel") return null;
  return mapValues(at, (v) => {
    let dir = resolvePath(v || ".", scope);
    while (dir !== null && !existsSync(join(dir, ".git")))
      dir = dirname(dir) === dir ? null : dirname(dir);
    return dir;
  });
}
