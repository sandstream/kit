/**
 * Whether agent work in this repository reaches a remote, or piles up on one machine.
 *
 * An agent that follows a goal such as "prepare changes locally" can stack hundreds of commits
 * on local branches for days: no CI runs on them, no one reviews them, and they exist on one
 * disk only. It often also opens one worktree per commit. No gate stops that, because nothing
 * is run: the risk is in what is not done. This row makes the pile visible in every `kit check`.
 *
 * Reads, with the remote-tracking refs as last fetched (no network):
 * - the commits that the checked-out HEAD of some worktree reaches and no remote ref contains
 *   (`rev-list --timestamp <heads> --not --remotes`), and the committer time of the oldest one;
 * - the number of linked worktrees.
 *
 * Only checked-out work counts. A branch kept after its worktree is removed (for example one
 * whose content reached main in a squash merge) is not counted, so removing a finished worktree
 * clears it.
 *
 * A repository with no remote is skipped: there is nowhere to publish to.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const NAME = "unpublished commits";

/**
 * `kit check` runs in repositories it does not trust. Repo-local config must not start a
 * program: no fsmonitor hook, and plumbing (`rev-list`) that verifies no signature.
 */
const HARDEN = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  "log.showSignature=false",
  "-c",
  "gpg.program=false",
];

/** Limits from the global rule "publish continuously": 20 commits, one day, and a sane worktree count. */
export const MAX_UNPUBLISHED_COMMITS = 20;
export const MAX_UNPUBLISHED_AGE_HOURS = 24;
export const MAX_LINKED_WORKTREES = 20;

export interface UnpublishedState {
  /** Commits on local branches that no remote ref contains. */
  commits: number;
  /** Committer time (Unix seconds) of the oldest such commit; null when there are none. */
  oldest: number | null;
  /** Linked worktrees, the main working tree not counted. */
  worktrees: number;
}

/** The row for a measured state. Pure: `now` is Unix seconds. */
export function unpublishedRow(state: UnpublishedState, now: number): SecurityCheckResult {
  const row = { category: "governance" as const, name: NAME };
  const ageHours = state.oldest === null ? 0 : Math.floor((now - state.oldest) / 3600);
  const summary =
    `${state.commits} commit(s) in checked-out worktrees are on no remote` +
    (state.oldest === null ? "" : `, the oldest ${ageHours} h old`) +
    `; ${state.worktrees} linked worktree(s)`;
  const over: string[] = [];
  if (state.commits > MAX_UNPUBLISHED_COMMITS)
    over.push(`more than ${MAX_UNPUBLISHED_COMMITS} commits`);
  if (ageHours >= MAX_UNPUBLISHED_AGE_HOURS) over.push(`older than ${MAX_UNPUBLISHED_AGE_HOURS} h`);
  if (state.worktrees > MAX_LINKED_WORKTREES)
    over.push(`more than ${MAX_LINKED_WORKTREES} worktrees`);
  if (over.length === 0) return { ...row, status: "pass", detail: summary };
  return {
    ...row,
    status: "warn",
    severity: "medium",
    detail: `${summary} (${over.join(", ")}): the work has no CI and no review, and exists on this machine only`,
    suggestion:
      "push the branches and open pull requests, one topic each; remove worktrees whose commits are on main and keep the branch. A goal or plan does not override this: only the owner can.",
  };
}

/** Measures `root`; null outside a git work tree or when the repository has no remote. */
async function measure(root: string, env: NodeJS.ProcessEnv): Promise<UnpublishedState | null> {
  const opts = { cwd: root, env: { ...env, GIT_OPTIONAL_LOCKS: "0" }, timeout: 20_000 };
  const git = (args: string[]) => execFileNoThrow("git", [...HARDEN, ...args], opts);
  const inside = await git(["rev-parse", "--is-inside-work-tree"]);
  if (!inside.ok || inside.stdout.trim() !== "true") return null;
  const remotes = await git(["remote"]);
  if (!remotes.ok || remotes.stdout.trim() === "") return null;
  const list = await git(["worktree", "list", "--porcelain"]);
  if (!list.ok) return null;
  const lines = list.stdout.split("\n");
  const trees = lines.filter((l) => l.startsWith("worktree ")).length;
  const heads = [
    ...new Set(lines.filter((l) => /^HEAD [0-9a-f]{40,64}$/.test(l)).map((l) => l.slice(5))),
  ];
  if (heads.length === 0) return { commits: 0, oldest: null, worktrees: Math.max(0, trees - 1) };
  const log = await git(["rev-list", "--timestamp", ...heads, "--not", "--remotes"]);
  if (!log.ok) return null;
  let commits = 0;
  let oldest: number | null = null;
  for (const l of log.stdout.split("\n")) {
    const t = Number(l.split(" ")[0]);
    if (!Number.isFinite(t) || t <= 0) continue;
    commits++;
    if (oldest === null || t < oldest) oldest = t;
  }
  return { commits, oldest, worktrees: Math.max(0, trees - 1) };
}

/** One row on local work that has not reached a remote; none outside git or without a remote. */
export async function checkUnpublishedCommits(
  root: string,
  env: NodeJS.ProcessEnv = process.env,
  now: number = Math.floor(Date.now() / 1000),
): Promise<SecurityCheckResult[]> {
  const state = await measure(root, env);
  return state ? [unpublishedRow(state, now)] : [];
}
