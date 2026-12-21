/**
 * Which branches a `git push` updates when the command line does not say: a push with no refspec
 * (`git push`, `git push origin`), or with `HEAD`/`@` as the refspec.
 *
 * `install-gate-irreversible` reads the refspec, and a push with none names no target in the
 * text. The target is in the repository instead: the current branch in `HEAD`, and `push.default`,
 * `branch.<name>.merge` and `remote.<name>.push` in git's config. This reads those files under
 * the command's directory, without running git, the way `git` finds them: up from the directory
 * to the first `.git` (a directory, or a worktree's `.git` file naming its gitdir), and the
 * worktree's `commondir` for the shared config.
 *
 * Read: the repository config and the global one (`GIT_CONFIG_GLOBAL`, else
 * `$XDG_CONFIG_HOME/git/config` and `~/.gitconfig`). Not read: the system config, `include`
 * directives, `config.worktree`, and `GIT_DIR`/`GIT_CONFIG_*` set in the command itself.
 */
import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

/** Every branch that matches on the remote: `push.default=matching`, or a `*` push refspec. */
export const ALL_BRANCHES = "*";

type Entry = "dir" | "file" | "none" | "error";

function entry(path: string): Entry {
  try {
    const s = statSync(path, { throwIfNoEntry: false });
    if (!s) return "none";
    return s.isDirectory() ? "dir" : "file";
  } catch {
    return "error";
  }
}

function readText(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

/** The git dir `dir` holds: undefined when it holds none, null when one is there but unreadable. */
function gitDirAt(dir: string): string | null | undefined {
  const dotGit = join(dir, ".git");
  const kind = entry(dotGit);
  if (kind === "dir") return dotGit;
  if (kind === "error") return null;
  if (kind === "file") {
    const m = /^gitdir:\s*(.+?)\s*$/m.exec(readText(dotGit) ?? "");
    return m ? resolve(dir, m[1]!) : null;
  }
  // A bare repository, or a git dir itself.
  return entry(join(dir, "HEAD")) === "file" && entry(join(dir, "objects")) === "dir"
    ? dir
    : undefined;
}

/** The nearest git dir at or above `start`: undefined outside a repository, null when unreadable. */
function findGitDir(start: string): string | null | undefined {
  for (let dir = resolve(start); ; dir = dirname(dir)) {
    const found = gitDirAt(dir);
    if (found !== undefined) return found;
    if (dirname(dir) === dir) return undefined;
  }
}

/** The branch `HEAD` names; "" when detached; null when `HEAD` cannot be read. */
function currentBranch(gitDir: string): string | null {
  const head = readText(join(gitDir, "HEAD"))?.trim();
  if (head === undefined) return null;
  const ref = /^ref:\s*(\S+)$/.exec(head);
  if (ref) return ref[1]!.startsWith("refs/heads/") ? ref[1]!.slice("refs/heads/".length) : "";
  return /^[0-9a-f]{40,64}$/.test(head) ? "" : null;
}

/** `[section "sub"]` → `section.sub`, `[section]` → `section`; the section name is case-blind. */
function sectionName(line: string): string | null {
  const m = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]/.exec(line);
  if (!m) return null;
  return m[2] === undefined ? m[1]!.toLowerCase() : `${m[1]!.toLowerCase()}.${m[2]}`;
}

function configValue(raw: string): string {
  const unquoted = /^"(.*)"\s*(?:[#;].*)?$/.exec(raw);
  return unquoted ? unquoted[1]! : raw.replace(/\s[#;].*$/, "").trim();
}

/** `key = value` lines of a git config file, as `section.sub.key` (key lower-cased) → values. */
function parseConfig(text: string, into: Map<string, string[]>): void {
  let section = "";
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (line.startsWith("[")) {
      section = sectionName(line) ?? "";
      continue;
    }
    const m = /^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$/.exec(line);
    if (!m || !section) continue;
    const key = `${section}.${m[1]!.toLowerCase()}`;
    into.set(key, [...(into.get(key) ?? []), configValue(m[2] ?? "true")]);
  }
}

function globalConfigPaths(): string[] {
  const explicit = process.env.GIT_CONFIG_GLOBAL;
  if (explicit !== undefined) return explicit ? [explicit] : [];
  const xdg = process.env.XDG_CONFIG_HOME || join(homedir(), ".config");
  return [join(xdg, "git", "config"), join(homedir(), ".gitconfig")];
}

function readConfigFiles(paths: string[]): Map<string, string[]> {
  const config = new Map<string, string[]>();
  for (const path of paths) {
    const text = readText(path);
    if (text !== null) parseConfig(text, config);
  }
  return config;
}

/** Global config first, then the repository's, so the repository's last value wins. */
function readConfig(gitDir: string): Map<string, string[]> {
  const common = readText(join(gitDir, "commondir"))?.trim();
  const commonDir = common ? resolve(gitDir, common) : gitDir;
  return readConfigFiles([...globalConfigPaths(), join(commonDir, "config")]);
}

/** git's config as `dir` sees it (`section.sub.key` → values), and the branch checked out there. */
export interface GitConfigView {
  config: Map<string, string[]>;
  /** "" when detached, outside a repository, or in a directory that does not exist yet. */
  branch: string;
}

/**
 * The config a git command in `dir` reads: the global config, then the repository's. Outside a
 * repository, or in a directory that does not exist yet (`git init x && cd x && …`), only the
 * global config. null when a repository is there but cannot be read.
 */
export function gitConfigAt(dir: string): GitConfigView | null {
  if (entry(dir) === "none") return { config: readConfigFiles(globalConfigPaths()), branch: "" };
  const gitDir = findGitDir(dir);
  if (gitDir === null) return null;
  if (gitDir === undefined) return { config: readConfigFiles(globalConfigPaths()), branch: "" };
  const branch = currentBranch(gitDir);
  return branch === null ? null : { config: readConfig(gitDir), branch };
}

const last = (config: Map<string, string[]>, key: string) => config.get(key)?.at(-1);
const branchName = (ref: string) => ref.replace(/^\+/, "").replace(/^refs\/heads\//, "");

/** The destinations of configured `remote.<name>.push` refspecs, with `HEAD` as `branch`. */
function configuredPushTargets(config: Map<string, string[]>, branch: string): string[] {
  const specs = [...config].filter(([k]) => /^remote\..+\.push$/.test(k)).flatMap(([, v]) => v);
  return specs.map((spec) => {
    const target = branchName(spec.slice(spec.lastIndexOf(":") + 1));
    if (target.includes("*")) return ALL_BRANCHES;
    return target === "HEAD" || target === "@" ? branch : target;
  });
}

/** What a refspec-less push updates under `push.default`, from the current `branch`. */
function defaultPushTargets(config: Map<string, string[]>, branch: string): string[] {
  const mode = (last(config, "push.default") ?? "simple").toLowerCase();
  if (mode === "matching") return [ALL_BRANCHES];
  if (mode === "nothing" || !branch) return [];
  if (mode !== "upstream" && mode !== "tracking") return [branch];
  const merge = last(config, `branch.${branch}.merge`);
  return [merge ? branchName(merge) : branch];
}

/**
 * The remote branches a push from `dir` updates when its command line names none (`refspec`
 * "none") or names `HEAD`/`@` (`refspec` "head"). `ALL_BRANCHES` stands for every matching branch.
 * [] when the push updates no branch (no repository: git refuses it; a detached `HEAD`).
 * null when the repository is there but its `HEAD` cannot be read.
 */
export function implicitPushTargets(dir: string, refspec: "none" | "head"): string[] | null {
  const gitDir = findGitDir(dir);
  if (gitDir === undefined) return [];
  if (gitDir === null) return null;
  const branch = currentBranch(gitDir);
  if (branch === null) return null;
  if (refspec === "head") return branch ? [branch] : [];
  const config = readConfig(gitDir);
  const configured = configuredPushTargets(config, branch).filter(Boolean);
  return configured.length > 0 ? configured : defaultPushTargets(config, branch);
}

/** The default branch names a push may not update. */
export const DEFAULT_BRANCHES = new Set(["main", "master"]);
/** A directory whose branch cannot be read; `?` cannot be part of a branch name. */
export const UNREADABLE = "?";

/** Directories a command may run git in: the gate's cwd and every `cd`; null for one unknown. */
export type PushDirs = Array<string | null>;

function cdTarget(base: string | null, arg: string | undefined): string | null {
  if (arg === undefined) return homedir();
  if (base === null || arg === "-" || /[$`]/.test(arg)) return null;
  if (arg === "~" || arg.startsWith("~/")) return join(homedir(), arg.slice(1));
  return arg.startsWith("~") ? null : resolve(base, arg);
}

/** `cd <dir>` / `pushd <dir>` adds `<dir>` to `dirs`: any of them may be where a later push runs. */
export function followCd(dirs: PushDirs | undefined, words: string[]): void {
  if (!dirs || (words[0] !== "cd" && words[0] !== "pushd")) return;
  const arg = words.slice(1).find((w) => !w.startsWith("-") || w === "-");
  dirs.push(cdTarget(dirs.at(-1) ?? null, arg));
}

const CONFIG_SHAPING = /^(push|remote|branch)\./i;

/** git's own options before the subcommand: `-C <dir>` moves, a git-dir or push config is unknown. */
export function gitDirs(globals: string[], dirs: PushDirs | undefined): PushDirs | undefined {
  if (!dirs) return undefined;
  let out = dirs;
  for (let i = 0; i < globals.length; i++) {
    const opt = globals[i]!;
    if (/^--(git-dir|work-tree)(=|$)/.test(opt)) return [null];
    if (opt === "-c" && CONFIG_SHAPING.test(globals[i + 1] ?? "")) return [null];
    if (opt === "-C") out = out.map((d) => cdTarget(d, globals[i + 1] ?? "-"));
  }
  return out;
}

/**
 * The first default branch (or `ALL_BRANCHES`) that a push with no refspec, or with `HEAD`,
 * updates from any of `dirs`; `UNREADABLE` when one directory's branch cannot be read; null when
 * none of them pushes a default branch.
 */
export function defaultBranchPushed(dirs: PushDirs, refspec: "none" | "head"): string | null {
  for (const dir of dirs) {
    const targets = dir === null ? null : implicitPushTargets(dir, refspec);
    if (targets === null) return UNREADABLE;
    const found = targets.find((t) => t === ALL_BRANCHES || DEFAULT_BRANCHES.has(t));
    if (found) return found;
  }
  return null;
}
