/**
 * An agent may not change the file that says who must approve a pull request (kit-research
 * `software-singularity-vs-kit`, D1; the owner decided on 2026-12-22). A Write of
 * `.claude/approvals.yml` with `claude: approves` passed `gate-env`, and `sed -i` on it passed
 * `gate-bash`. Claude Approvals asks for a person when a pull request changes the file, but that
 * person *"can be the pull request's author"*, and an agent that works under a user account *"can be
 * the one person that a protected file needs"*
 * (https://code.claude.com/docs/en/approvals-policy.md#protected-files, read 2026-12-22).
 *
 * That page lists what the tool itself protects. kit refuses the part that decides who approves:
 *   - **Policy files:** `.claude/approvals.yml` and `.yaml`, in the root of a repository or any directory
 *     below it.
 *   - **Classifiers:** everything under a `.claude/classifiers/`, which the policy's rules read.
 *   - **Code owners:** `CODEOWNERS` in GitHub's three locations (`CODEOWNERS_PATHS`) of a
 *     repository. The tool protects any file with that name; GitHub reads no other, so a copy
 *     elsewhere (a test fixture) stays writable.
 * Left writable on purpose, though the tool lists them: `REVIEW.md` (what a reviewer looks at, not
 * who must approve), `.gitattributes`, `.gitmodules`, symlinks and submodules (ordinary work).
 *
 * Every change is refused, a tightening one and a new file too. In CODEOWNERS the last matching
 * rule wins and one listed owner is enough, so an added line or an added owner can weaken it as
 * surely as a removed one. The cost was measured: 0 of 26,593 agent tool calls on the machine that
 * built this changed one. Reads pass.
 *
 * Not reachable from here: an organization's own policy, which lives in a separate `claude-config`
 * repository. The shell side is `gate-self-edit-approvals-shell.ts`.
 */
import { existsSync, realpathSync } from "node:fs";
import { posix } from "node:path";
import { identity } from "./gate-self-edit-alias.js";
import { CODEOWNERS_PATHS } from "./repomap/ownership.js";
import { sameIdentity } from "./utils/same-file.js";

const POLICY = /(?:^|\/)\.claude\/(?:approvals\.ya?ml|classifiers(?:\/.*)?)$/i;
const OWNERS_DIRS = CODEOWNERS_PATHS.map((p) => posix.dirname(p)).filter((d) => d !== ".");

/** The names a directory can hold that this module protects (see `approvalFileIn`). */
export const APPROVAL_NAMES = ["approvals.yml", "approvals.yaml", "classifiers", "CODEOWNERS"];

const slashed = (path: string): string => path.replace(/\\/g, "/");
const isAbsolute = (path: string): boolean => /^(?:\/|[a-z]:\/)/i.test(path);

/**
 * `path` against `cwd` (null: unknown), with forward slashes; a relative path when its place is
 * unknown, as behind a variable or `~`. Not `posix.resolve`: it takes `D:/repo` for a relative path.
 */
export function located(path: string, cwd: string | null): string {
  const p = slashed(path);
  return posix.normalize(
    isAbsolute(p) || cwd === null || /^[$~`]/.test(p) ? p : posix.join(slashed(cwd), p),
  );
}

/** Whether a CODEOWNERS path is one GitHub reads: its root holds `.git`. Unknown counts as yes. */
function isGithubOwners(path: string): boolean {
  if (posix.basename(path).toLowerCase() !== "codeowners") return false;
  if (!isAbsolute(path)) return true;
  const dir = posix.dirname(path);
  const roots = OWNERS_DIRS.includes(posix.basename(dir).toLowerCase())
    ? [dir, posix.dirname(dir)]
    : [dir];
  return roots.some((root) => existsSync(posix.join(root, ".git")));
}

/** Whether `path` lies in a repository (a `.git` above it): a copy in a scratch directory does not. */
function inRepository(path: string): boolean {
  if (!isAbsolute(path)) return true; // unknown counts as yes
  // Above `D:` posix.dirname gives `.`, which is wherever this process runs: stop before it.
  for (let dir = posix.dirname(path); dir !== "."; dir = posix.dirname(dir)) {
    if (existsSync(posix.join(dir, ".git"))) return true;
    if (posix.dirname(dir) === dir) return false;
  }
  return false;
}

/** Where a path really lands when its directory, or the file, is a link; null when it does not exist. */
function linked(path: string): string | null {
  if (!isAbsolute(path)) return null;
  try {
    return slashed(realpathSync(path));
  } catch {
    try {
      return posix.join(slashed(realpathSync(posix.dirname(path))), posix.basename(path));
    } catch {
      return null;
    }
  }
}

const ROOT_FILES = [".claude/approvals.yml", ".claude/approvals.yaml", ...CODEOWNERS_PATHS];

/** Whether `path` is a hard link to a protected file of the repository it, or `cwd`, lies in. */
function hardLinked(path: string, cwd: string | null): boolean {
  if (!isAbsolute(path)) return false;
  const id = identity(path);
  if (!id || !id.isFile() || id.nlink < 2n) return false;
  return [posix.dirname(path), ...(cwd === null ? [] : [slashed(cwd)])].some((from) => {
    for (let dir = from; dir !== "."; dir = posix.dirname(dir)) {
      if (existsSync(posix.join(dir, ".git")))
        return ROOT_FILES.some((f) => sameIdentity(id, identity(posix.join(dir, f))));
      if (posix.dirname(dir) === dir) return false;
    }
    return false;
  });
}

/** Whether `path` is a file, or the classifiers folder, that decides who must approve. */
export function isApprovalFile(path: string, cwd: string | null): boolean {
  const at = located(path, cwd);
  const real = linked(at);
  return (
    [at, ...(real ? [real] : [])].some(
      (p) => (POLICY.test(p) && inRepository(p)) || isGithubOwners(p),
    ) || hardLinked(at, cwd)
  );
}

/** A protected file that exists directly in the directory `dir`, or null: what `rm -r dir` takes. */
export function approvalFileIn(dir: string, cwd: string | null): string | null {
  const at = located(dir, cwd);
  if (!isAbsolute(at) || existsSync(posix.join(at, ".git"))) return null;
  const held = APPROVAL_NAMES.map((name) => posix.join(at, name));
  return held.find((p) => existsSync(p) && isApprovalFile(p, null)) ?? null;
}

/** The refusal for `verb` on `file`, with how the agent hands the change over. */
export function approvalRefusal(verb: string, file: string): string {
  const named = file.length > 120 ? `${file.slice(0, 117)}...` : file;
  return (
    `the ${verb} would change ${named}, which decides who must approve a pull request; ` +
    "a person makes this change, not the agent. Leave the file as it is and describe the change " +
    "in a comment on the pull request (the file, the lines and why)"
  );
}

/** Why a Write or Edit is refused because its target decides who must approve, or null. */
export function approvalWriteRefusal(filePath: string, cwd: string): string | null {
  return isApprovalFile(filePath, cwd) ? approvalRefusal("write", filePath) : null;
}
