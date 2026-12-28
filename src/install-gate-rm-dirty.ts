/**
 * `rm -r` over tracked files with uncommitted changes.
 *
 * `gate-bash` passed `rm -rf src` (a tracked directory) with exit 0 (kit-research
 * `claude-code-build-apps-tips-vs-kit`): only `/`, `~`, `.`, `..` and `.git` were protected
 * (`install-gate-irreversible`). Deleting a clean tracked directory is undone by
 * `git restore`; deleting one whose tracked files hold uncommitted changes loses those changes.
 * So for a recursive `rm`, each named path is asked about with
 * `git status --porcelain -z -- <path>` in each directory the command may run in, and the command
 * is refused when a tracked file under it is modified or staged. The refusal names up to five.
 *
 * Allowed on purpose: a clean path, a path holding only untracked or ignored files (build output,
 * `node_modules`), and a path outside any repository. A file already deleted in the work tree has
 * nothing left for `rm` to lose and is not counted.
 *
 * Fail-open where git says there is nothing to protect: the directory is not a repository, the
 * path is outside it, or git is not installed. Anything else that stops git from answering (a
 * timeout, a corrupt index) refuses the command, the gate's fail-closed convention for what cannot
 * be undone. git runs without a shell, with `LC_ALL=C` so its messages can be read, and with
 * `GIT_OPTIONAL_LOCKS=0` so the gate never takes the index lock.
 *
 * The same question is asked for the other commands that drop a path's uncommitted changes:
 * `git rm -f` / `--force` (without it git refuses a changed file itself), `git checkout` and
 * `git restore` on a path (`install-gate-irreversible` refuses them on the whole tree, with no git
 * call), `find <paths> … -exec rm` (each start path), and a recursive delete with a literal path in
 * inline interpreter code (`install-gate-interp-remove`). The refusal names the command form.
 *
 * Not covered: PowerShell `Remove-Item -Recurse` and `rmdir /s` (read for protected targets only),
 * `find -delete`, a non-recursive `rm` of one changed file, a path an interpreter computes, and
 * `git checkout <name>` without `--` where `<name>` is both a branch and a changed path (git
 * switches branch then; kit asks about the path and refuses). Each path costs one `git status`, so
 * past `MAX_PATHS` the rest are not asked about one by one: they pass only when the whole work tree
 * holds no uncommitted change.
 */
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import type { Irreversible } from "./install-gate-irreversible.js";

const DISCARD = "discards uncommitted work";
const MAX_PATHS = 16;
const SHOWN = 5;
const TIMEOUT_MS = 5_000;
const UNREAD = "git status could not be read, so uncommitted changes under it cannot be ruled out";

/** git said there is no work tree to protect here, or that the path's own directory does not exist. */
const NOTHING_TO_PROTECT =
  /not a git repository|is outside repository|outside of the work ?tree|invalid path .*no such file/i;

/** Changed tracked files in `git status --porcelain -z` output: neither untracked, ignored nor gone. */
export function changedTracked(porcelain: string): string[] {
  const entries = porcelain.split("\0");
  const files: string[] = [];
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    if (entry.length < 4) continue;
    const xy = entry.slice(0, 2);
    if (xy[0] === "R" || xy[0] === "C") i++; // the next entry is the original path
    if (xy === "??" || xy === "!!" || /^[ D]{2}$/.test(xy)) continue;
    files.push(entry.slice(3));
  }
  return files;
}

/** git's answers during `withRememberedStatus`, by directory and path. */
let answers: Map<string, string[] | null> | null = null;
/** Paths asked about for one command's scripts; past it git counts as unable to answer. */
const MAX_ASKED = 32;

/**
 * Run `work`, asking git once about each path: finding the line of a refused script gates parts of
 * the same text many times. Only inside this call, so a later command sees later changes.
 */
export async function withRememberedStatus<T>(work: () => Promise<T>): Promise<T> {
  answers ??= new Map();
  try {
    return await work();
  } finally {
    answers = null;
  }
}

/** Changed tracked files under `path` in `dir`, `[]` when git says there is none to protect, null when git could not answer. */
export function changedUnder(dir: string, path: string): string[] | null {
  const key = `${dir}\0${path}`;
  const known = answers?.get(key);
  if (known !== undefined) return known;
  if (answers && answers.size >= MAX_ASKED) return null;
  const found = askGit(dir, path);
  answers?.set(key, found);
  return found;
}

function askGit(dir: string, path: string): string[] | null {
  const run = spawnSync("git", ["status", "--porcelain", "-z", "--", path], {
    cwd: dir,
    encoding: "utf-8",
    env: { ...process.env, LC_ALL: "C", LANGUAGE: "C", GIT_OPTIONAL_LOCKS: "0" },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: TIMEOUT_MS,
    windowsHide: true,
  });
  const code = (run.error as NodeJS.ErrnoException | undefined)?.code;
  if (code === "ENOENT") return []; // no git, so no repository git could restore from
  if (run.error || run.status === null) return null;
  if (run.status !== 0) return NOTHING_TO_PROTECT.test(run.stderr) ? [] : null;
  return changedTracked(run.stdout);
}

function refusal(named: string, detail: string): Irreversible {
  return {
    kind: DISCARD,
    named,
    reason:
      `cannot be undone: ${DISCARD} (${named}: ${detail}). Commit them first, or save them with ` +
      "`git diff > work.patch`; an agent does not run a command that cannot be undone (fail-closed)",
  };
}

function changedDetail(files: string[]): string {
  const more = files.length > SHOWN ? ` and ${files.length - SHOWN} more` : "";
  return `tracked files with uncommitted changes: ${files.slice(0, SHOWN).join(", ")}${more}`;
}

/**
 * The refusal for `rm -r <targets>` run in any of `dirs`, or null. Without `dirs` (the pure
 * reading of a command, no cwd known) nothing is asked.
 */
export function dirtyRemoval(
  targets: string[],
  dirs: Array<string | null> | undefined,
  label = "rm -r",
): Irreversible | null {
  if (!dirs) return null;
  const known = [...new Set(dirs.filter((d): d is string => d !== null).map((d) => resolve(d)))];
  // Changes git names come before a path it could not answer for.
  let unread: Irreversible | null = null;
  for (const target of targets.slice(0, MAX_PATHS)) {
    for (const dir of known) {
      const files = changedUnder(dir, target);
      const named = `${label} ${target}`;
      if (files === null) {
        unread ??= { ...refusal(named, UNREAD), unread: true };
        continue;
      }
      if (files.length > 0) return refusal(named, changedDetail(files));
    }
  }
  if (unread || targets.length <= MAX_PATHS) return unread;
  return unaskedRemoval(targets.length, known, label);
}

/** The refusal for the paths past `MAX_PATHS`, when a work tree they may stand in has changes. */
function unaskedRemoval(count: number, dirs: string[], label: string): Irreversible | null {
  for (const dir of dirs) {
    const files = changedUnder(dir, ":/");
    if (files !== null && files.length === 0) continue;
    const detail = files === null ? UNREAD : `the work tree has ${changedDetail(files)}`;
    const named = `${label} with ${count} paths`;
    const why = `kit checks the first ${MAX_PATHS}, and ${detail}; remove fewer paths per command`;
    return { ...refusal(named, why), unread: true };
  }
  return null;
}
