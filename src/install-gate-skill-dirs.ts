/**
 * A clone or copy into a skills directory is an install.
 *
 * `npx skills add <source>` is triaged, but `git clone <url> ~/.claude/skills/x`, `cp -r`, `mv` and
 * `rsync` into the same directory passed `gate-bash` with exit 0 (kit-research open-items #2 and
 * `claude-red-vs-kit`, decision-sweep-2026-12-04 item 1.3). The agent loads what lands there at its
 * next start, with the tools its SKILL.md asks for. Each such command now needs a fresh `kit triage
 * skill <source>` receipt in the gate's directory (`.kit-triage.jsonl`, the 7-day window every
 * receipt reader uses); a local source also has to still hold the files that were triaged.
 *
 * The skills directories are the harness table's (src/utils/harness-paths.ts), at any depth (a project's `.claude/skills` or the
 * home directory's), plus `$CODEX_HOME/skills` and the user-level folders that sit elsewhere.
 * Destinations are resolved with `node:path` against the gate's directory and each literal `cd`,
 * with `~`, `$HOME` and set environment variables expanded, and compared by realpath, without
 * case. A destination or source that cannot be resolved (an unset variable, a glob, `$(…)`) is
 * refused (fail-closed). Moving a skill that is already in a skills directory adds nothing new and
 * passes.
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { inScriptFile, warnsOnly } from "./install-gate-script-rule.js";
import { valuesRead } from "./install-gate-shell-vars.js";
import { ownerRepoArg } from "./install-gate-repos.js";
import { nestedBodies } from "./install-gate-shells.js";
import { shellSegments } from "./install-gate-words.js";
import { readSkillDir, skillDigest } from "./skill-triage-binding.js";
import { TRIAGE_LOG_FILE, TRIAGE_MAX_AGE_DAYS } from "./triage-receipt.js";
import { harnessPaths } from "./utils/harness-paths.js";

/**
 * The `<dir>/skills` folders, by their parent's name, that a harness loads skills from: every project
 * skills folder in the harness table (src/utils/harness-paths.ts), read by kit or not, since a copy
 * into any of them is an install.
 */
const SKILL_PARENTS = new Set(
  harnessPaths({ surface: "skills", base: "project" }).map((h) => h.parts[0]!.toLowerCase()),
);
/** User-level skills folders, from the same table: OpenCode's `~/.config/opencode/skills` and the rest. */
const USER_SKILL_DIRS = harnessPaths({ surface: "skills", base: "home" }).map((h) => [...h.parts]);

/** Per command, the options that take the next word as a value (and so name no path). */
const VALUE_OPTIONS: Record<string, ReadonlySet<string>> = {
  git: new Set([
    ...["-b", "--branch", "-o", "--origin", "--depth", "-c", "--config", "--reference"],
    ...["--separate-git-dir", "--template", "-u", "--upload-pack", "--filter", "--shallow-since"],
    ...["--shallow-exclude", "-j", "--jobs", "--server-option", "--bundle-uri", "--ref-format"],
  ]),
  cp: new Set(["-S", "--suffix"]),
  mv: new Set(["-S", "--suffix"]),
  rsync: new Set([
    ...["-e", "--rsh", "--exclude", "--include", "-f", "--filter", "--files-from", "-M"],
    ...["--rsync-path", "--chmod", "--log-file", "--temp-dir", "--partial-dir", "--port"],
    ...["--compare-dest", "--copy-dest", "--link-dest", "--backup-dir", "--suffix", "-B"],
  ]),
};
const UNRESOLVED = /[`*?[\]{}]|\$\(|\$/;
const REMOTE = /^(?:[a-z][a-z0-9+.-]*:\/\/|[\w.-]+@[\w.-]+:|[\w.-]+:(?![\\/]))/i;

export interface SkillCopy {
  /** The command as the refusal names it. */
  named: string;
  /** The skills folder the destination resolved into, or null when it could not be resolved. */
  into: string | null;
  /** Each source, as typed. */
  sources: string[];
  dest: string;
  /** A file goes to a name beside it (`mv "$f.new" "$f"`), so no folder gets anything from outside. */
  beside: boolean;
  /** Every value of the variables in the target is known, and the command is read with each. */
  read?: boolean;
  /** The directories a relative source is read from, after any `cd`. */
  dirs: (string | null)[];
}

interface Context {
  dirs: (string | null)[];
  home: string;
  env: Record<string, string | undefined>;
}

/** `~`, `$HOME`, `${VAR}` and `$VAR` expanded from the environment; null when one is unset. */
function expand(word: string, ctx: Context): string | null {
  let out = word.replace(/^~(?=$|[\\/])/, ctx.home);
  let unset = false;
  out = out.replace(/\$\{(\w+)\}|\$(\w+)/g, (_, a: string | undefined, b: string | undefined) => {
    const name = (a ?? b)!;
    const value = name === "HOME" ? ctx.home : ctx.env[name];
    if (value === undefined || value === "") unset = true;
    return value ?? "";
  });
  return unset || UNRESOLVED.test(out) || out.startsWith("~") ? null : out;
}

/** The path as the file system has it: the realpath of its deepest existing ancestor, plus the rest. */
function realish(path: string): string {
  let head = path;
  const rest: string[] = [];
  for (;;) {
    try {
      return join(realpathSync.native(head), ...rest.reverse());
    } catch {
      const up = dirname(head);
      if (up === head) return path;
      rest.push(basename(head));
      head = up;
    }
  }
}

const parts = (path: string) =>
  path
    .toLowerCase()
    .split(/[\\/]+/)
    .filter(Boolean);

/** The skills folder `path` lies in (or is), or null. Case is ignored: macOS and Windows ignore it. */
function skillsFolder(path: string, ctx: Context): string | null {
  const real = realish(path);
  const p = parts(real);
  const codexHome = ctx.env.CODEX_HOME ? parts(realish(join(ctx.env.CODEX_HOME, "skills"))) : [];
  const homeParts = parts(realish(ctx.home));
  const prefixes = [codexHome, ...USER_SKILL_DIRS.map((d) => [...homeParts, ...d])];
  for (const prefix of prefixes) {
    if (prefix.length > 0 && prefix.every((seg, i) => p[i] === seg)) return real;
  }
  for (let i = 0; i + 1 < p.length; i++) {
    if (SKILL_PARENTS.has(p[i]!) && p[i + 1] === "skills") return real;
  }
  return null;
}

/** Every place `word` may resolve to: one per directory a `cd` may have left the command in. */
function places(word: string, ctx: Context): (string | null)[] {
  const value = expand(word, ctx);
  if (value === null) return [null];
  if (isAbsolute(value)) return [resolve(value)];
  return ctx.dirs.map((dir) => (dir === null ? null : resolve(dir, value)));
}

function operands(head: string, args: readonly string[]): { ops: string[]; target?: string } {
  const values = VALUE_OPTIONS[head]!;
  const ops: string[] = [];
  let target: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") return { ops: [...ops, ...args.slice(i + 1)], target };
    if (a === "-t" || a === "--target-directory") target = args[++i];
    else if (a.startsWith("--target-directory=")) target = a.slice(a.indexOf("=") + 1);
    else if (values.has(a)) i++;
    else if (!a.startsWith("-")) ops.push(a);
  }
  return { ops, target };
}

/** `git [-C <dir>] clone <repo> [<dir>]`: the repository and where it lands. */
function gitClone(words: readonly string[]): { sources: string[]; dest: string } | null {
  let i = 1;
  let base: string | undefined;
  for (; i < words.length && words[i]!.startsWith("-"); i++) {
    if (words[i] === "-C") base = words[++i];
    else if (words[i] === "-c") i++;
  }
  if (words[i] !== "clone") return null;
  const { ops } = operands("git", words.slice(i + 1));
  if (ops.length === 0) return null;
  const name = basename(ops[0]!.replace(/[\\/]+$/, "")).replace(/\.git$/i, "");
  const dest = ops[1] ?? name;
  return {
    sources: [ops[0]!],
    dest: base === undefined || isAbsolute(dest) ? dest : join(base, dest),
  };
}

/** `git clone`, `cp|mv|rsync <src…> <dest>` (or `-t <dest>`): the sources and the destination. */
function copyShape(words: readonly string[]): { sources: string[]; dest: string } | null {
  const head = bin(words[0] ?? "");
  if (head === "git") return gitClone(words);
  if (head !== "cp" && head !== "mv" && head !== "rsync") return null;
  const { ops, target } = operands(head, words.slice(1));
  const dest = target ?? (ops.length < 2 ? undefined : ops.at(-1));
  // `rsync … host:path` writes to another machine, whose skills kit does not gate.
  if (dest === undefined || (head === "rsync" && REMOTE.test(dest))) return null;
  return { sources: target === undefined ? ops.slice(0, -1) : ops, dest };
}

interface Receipt {
  keys: string[];
  digest?: string;
}

/** A remote source as one key: `github:owner/repo`, or the URL without case, `.git` or `/`. */
function remoteKey(source: string): string | null {
  if (!REMOTE.test(source) && !/^[\w.-]+\/[\w.-]+$/.test(source)) return null;
  const repo = ownerRepoArg(source);
  return repo ? `github:${repo.toLowerCase()}` : source.toLowerCase().replace(/(?:\.git)?\/*$/, "");
}

/** Fresh `kit triage skill` passes in `cwd`, each with the keys its target may be named by. */
function skillReceipts(cwd: string): Receipt[] {
  const file = join(cwd, TRIAGE_LOG_FILE);
  if (!existsSync(file)) return [];
  const cutoff = Date.now() - TRIAGE_MAX_AGE_DAYS * 24 * 3600 * 1000;
  const out: Receipt[] = [];
  for (const line of readFileSync(file, "utf8").split("\n")) {
    try {
      const e = JSON.parse(line) as { type?: unknown; target?: unknown; timestamp?: unknown };
      const at = typeof e.timestamp === "string" ? Date.parse(e.timestamp) : NaN;
      if (e.type !== "skill" || typeof e.target !== "string" || !(at >= cutoff)) continue;
      const remote = remoteKey(e.target);
      const keys = [realish(resolve(cwd, e.target)).toLowerCase(), ...(remote ? [remote] : [])];
      const digest = (e as { contentDigest?: unknown }).contentDigest;
      out.push({ keys, ...(typeof digest === "string" ? { digest } : {}) });
    } catch {
      /* a line that is not a receipt proves nothing */
    }
  }
  return out;
}

/** Why `source` has no usable receipt, or null when one covers it (or it is a skill already). */
function sourceGap(source: string, ctx: Context, receipts: Receipt[]): string | null {
  const remote = remoteKey(source);
  if (remote && (REMOTE.test(source) || places(source, ctx).every((p) => !p || !existsSync(p)))) {
    return receipts.some((r) => r.keys.includes(remote)) ? null : "has no fresh receipt";
  }
  for (const place of places(source, ctx)) {
    if (place === null) return "cannot be resolved";
    if (skillsFolder(place, ctx)) continue; // moving a skill between skills folders adds nothing
    const real = realish(place);
    const files = readSkillDir(real);
    const digest = files ? skillDigest(files) : undefined;
    const match = receipts.filter((r) => r.keys.includes(real.toLowerCase()));
    if (match.length === 0) return "has no fresh receipt";
    if (digest && !match.some((r) => r.digest === digest)) return "changed since its triage";
  }
  return null;
}

const runsText = (head: string) => SHELLS.has(head) || head === "eval";
const known = (word: string) => {
  const head = bin(word);
  return head === "git" || head === "cp" || head === "mv" || head === "rsync" || runsText(head);
};

/** A `cd` moves where later relative paths land; one that cannot be read makes them unknown. */
function followCd(words: readonly string[], ctx: Context): void {
  if (words[0] !== "cd" && words[0] !== "pushd") return;
  const arg = words.slice(1).find((w) => !w.startsWith("-"));
  ctx.dirs = arg === undefined ? [ctx.home] : places(arg, ctx);
}

/**
 * `mv $f.new $f`, `cp $f $f.bak`: one name is the other with a literal ending, so both stand in one
 * directory, whatever `$f` is. `$$` is only a number.
 */
function isBeside({ sources, dest }: { sources: string[]; dest: string }): boolean {
  const [short, long] = [sources[0] ?? "", dest].sort((a, b) => a.length - b.length) as string[];
  if (sources.length !== 1 || !short || short.endsWith("/") || !long!.startsWith(short))
    return false;
  return /^(?:[\w.-]|\$\$)+$/.test(long!.slice(short.length)) && !/[\s`*?[]|\$\(/.test(short);
}

function inWords(words: string[], depth: number, ctx: Context, out: SkillCopy[]): void {
  const head = bin(words[0] ?? "");
  const shape = copyShape(words);
  if (shape) {
    const into = places(shape.dest, ctx).map((p) =>
      p === null ? undefined : skillsFolder(p, ctx),
    );
    const unknown = into.includes(undefined);
    const folder = into.find((f) => typeof f === "string");
    if (unknown || folder) {
      const named = words.join(" ");
      const beside = isBeside(shape);
      out.push({ ...shape, named, into: unknown ? null : folder!, beside, dirs: ctx.dirs });
    }
    return;
  }
  if (depth >= MAX_DEPTH) return;
  if (runsText(head)) {
    for (const arg of words.slice(1).filter((a) => /\s/.test(a))) inText(arg, depth + 1, ctx, out);
  }
  const next = words.findIndex((w, i) => i > 0 && known(w));
  if ((WRAPPERS.has(head) || runsText(head)) && next > 0)
    inWords(words.slice(next), depth + 1, ctx, out);
}

function inText(text: string, depth: number, ctx: Context, out: SkillCopy[], closed = false): void {
  for (const segment of shellSegments(text)) {
    const words = segmentWords(segment);
    followCd(words, ctx);
    inWords(words, depth, ctx, out);
  }
  if (closed) return;
  for (const body of nestedBodies(text)) inText(body, depth + 1, ctx, out, true);
}

/** Every clone or copy in `command` whose destination is, or may be, a skills folder. */
export function skillFolderCopies(
  command: string,
  cwd: string | undefined,
  home = homedir(),
  env: Record<string, string | undefined> = process.env,
): SkillCopy[] {
  const out: SkillCopy[] = [];
  if (!command || command.length > 100_000) return out;
  inText(command, 0, { dirs: [cwd ?? null], home, env }, out);
  return out;
}

const short = (text: string) => (text.length > 120 ? `${text.slice(0, 117)}...` : text);

const PLAIN_LOOP_ITEM = /^[\w.@%+=-]+$/;
const UNSEEN_VAR_WRITE = /\b(?:eval|read|mapfile|readarray|getopts|source)\b|(?<=^|[;&|(\s])\.\s/;
const LOOP_HEADER = /\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]+)[;\n]\s*do\b/g;

/** Loop variables bound strictly to plain, slash-free literal items with no reassignment. */
function plainLoopVars(command: string): Set<string> {
  const vars = new Set<string>();
  if (!command.includes("for ") || UNSEEN_VAR_WRITE.test(command)) return vars;
  const assigned = new Set([...command.matchAll(/\b([A-Za-z_]\w*)\+?=/g)].map((m) => m[1]!));
  for (const m of command.matchAll(LOOP_HEADER)) {
    const name = m[1]!;
    const items = m[2]!.trim().split(/\s+/).filter(Boolean);
    if (items.length === 0 || assigned.has(name)) continue;
    if (items.every((item) => PLAIN_LOOP_ITEM.test(item) && item !== "." && item !== "..")) {
      vars.add(name);
    }
  }
  return vars;
}

/** True when every variable in `dest` is a plain loop variable checked via `withVariables`. */
function isPlainLoopDest(dest: string, loopVars: ReadonlySet<string>): boolean {
  if (loopVars.size === 0 || !dest.includes("$")) return false;
  const rest = dest.replace(
    /\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/g,
    (_, a?: string, b?: string) => (loopVars.has((a ?? b)!) ? "" : "$"),
  );
  return !/[$`*?[\\]/.test(rest);
}

/** Why one copy into a skills folder is refused, or null when receipts cover its sources. */
function copyRefusal(copy: SkillCopy, cwd: string | undefined, ctx: Context): string | null {
  const named = short(copy.named);
  if (copy.into === null) {
    if ((inScriptFile() && copy.beside) || copy.read) return null;
    const reason = `skill install: cannot resolve where \`${named}\` writes, so it may be a skills folder. Use a literal path (fail-closed)`;
    return warnsOnly({ reason, refusal: "untriaged code", unread: true }) ? null : reason;
  }
  const receipts = cwd ? skillReceipts(cwd) : [];
  for (const source of copy.sources) {
    const gap = sourceGap(source, ctx, receipts);
    if (!gap) continue;
    const where = cwd ? ` in ${cwd}` : "";
    return `skill install: \`${named}\` puts ${source} into ${copy.into}, and the source ${gap}${where}. Run \`kit triage skill ${source}\` first; a skills folder is loaded by the agent like \`npx skills add\` (fail-closed)`;
  }
  return null;
}

/** The gate's refusal for a skills-folder install with no fresh `kit triage skill` receipt. */
export function skillFolderRefusal(
  heredocs: { command: string; expansions: string[] },
  cwd: string | undefined,
  home = homedir(),
  env: Record<string, string | undefined> = process.env,
): string | null {
  const loopVars =
    heredocs.expansions.length > 0 ? plainLoopVars(heredocs.command) : new Set<string>();
  for (const text of [heredocs.command, ...heredocs.expansions]) {
    for (const copy of skillFolderCopies(text, cwd, home, env)) {
      const read =
        text === heredocs.command &&
        ((inScriptFile() && valuesRead(text, copy.dest)) || isPlainLoopDest(copy.dest, loopVars));
      const found = copyRefusal({ ...copy, read }, cwd, { dirs: copy.dirs, home, env });
      if (found) return found;
    }
  }
  return null;
}
