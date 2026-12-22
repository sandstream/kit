/**
 * `git stash` where the stash is shared.
 *
 * `refs/stash` lives in the repository's common directory, so every worktree of a repository reads
 * and writes one stack. With more than one worktree, one agent's `git stash pop` can apply the entry
 * another agent pushed from its own worktree; that once swapped changes between two sessions. So
 * where the repository has more than one worktree, `gate-bash` refuses every `git stash` form that
 * writes the stack (`git stash`, `push`, `save`, `store`) or applies an entry from it (`pop`,
 * `apply`, `branch`). `list`, `show` and `create` (which makes a commit but no stack entry) stay
 * allowed. `drop` and `clear` are refused everywhere as irreversible (`install-gate-irreversible`).
 * With exactly one worktree every other form stays allowed.
 *
 * The worktrees are counted by running `git worktree list --porcelain` in each directory the
 * command may run git in (the gate's cwd, every `cd`, `git -C`). A worktree git marks `prunable`
 * (its directory is gone) holds no session and is not counted, and neither is a bare repository's
 * own entry. When the count cannot be read (git did not run, the directory is not a repository,
 * `--git-dir` or `--work-tree` points elsewhere) the writing forms are refused: fail-closed.
 */
import type { RefusalClass } from "./install-gate-next-step.js";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";

/** What the gate refuses, with the refusal it prints. */
export interface SharedStash {
  /** The worktrees could not be counted. */
  unread?: true;
  kind: RefusalClass;
  named: string;
  reason: string;
}

// Subcommands that neither write `refs/stash` nor apply an entry from it. `drop` and `clear`
// are listed because the irreversible check has already refused them.
const READS = new Set(["list", "show", "create", "drop", "clear"]);
// What to do instead (a WIP branch, a worktree, a file copied aside) is the class's next step in
// `install-gate-next-step`, which `gate-bash` prints after this reason.
const KIND = "stash shared by worktrees";

/** Worktrees in `git worktree list --porcelain` output, minus a bare entry and `prunable` ones. */
export function countWorktrees(porcelain: string): number {
  let count = 0;
  for (const record of porcelain.split(/\r?\n\s*\r?\n/)) {
    const fields = record.split(/\r?\n/).map((f) => f.trim());
    if (!fields.some((f) => f.startsWith("worktree "))) continue;
    if (fields.some((f) => f === "bare" || f === "prunable" || f.startsWith("prunable "))) continue;
    count++;
  }
  return count;
}

/** The live worktrees of the repository at `dir`; null when git cannot tell. */
function worktreeCount(dir: string): number | null {
  try {
    const out = execFileSync("git", ["worktree", "list", "--porcelain"], {
      cwd: dir,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 10_000,
      windowsHide: true,
    });
    const count = countWorktrees(out);
    return count > 0 ? count : null;
  } catch {
    return null;
  }
}

/** git's own rule: no argument, or one that starts with `-`, is `git stash push`. */
function subcommand(args: string[]): string {
  const first = args[0];
  return first === undefined || first.startsWith("-") ? "push" : first;
}

/**
 * The most worktrees that share a stash among `dirs`, or null when one directory cannot be read.
 * Each directory is resolved through `node:path` and asked once.
 */
function sharingWorktrees(dirs: Array<string | null>): number | null {
  let most = 0;
  for (const dir of new Set(dirs.map((d) => (d === null ? null : resolve(d))))) {
    const count = dir === null ? null : worktreeCount(dir);
    if (count === null) return null;
    most = Math.max(most, count);
  }
  return most;
}

/**
 * The refusal for `git stash <args>` run in any of `dirs`, or null when it is allowed. Without
 * `dirs` (no cwd known: the pure reading of a command) nothing is refused here.
 */
export function sharedStash(
  args: string[],
  dirs: Array<string | null> | undefined,
): SharedStash | null {
  const action = subcommand(args);
  if (!dirs || READS.has(action)) return null;
  const named = args[0] === undefined ? "git stash" : `git stash ${action}`;
  const count = sharingWorktrees(dirs);
  if (count !== null && count <= 1) return null;
  const why =
    count === null
      ? "the worktrees of its repository could not be counted (git did not run, or this is not a " +
        "repository), and `refs/stash` is shared by every worktree"
      : `\`refs/stash\` is shared by the ${count} worktrees of this repository, so it can write ` +
        "another worktree's stash stack or apply another worktree's entry";
  const unread = count === null ? { unread: true as const } : {};
  return { kind: KIND, named, ...unread, reason: `refused: ${named}: ${why} (fail-closed)` };
}
