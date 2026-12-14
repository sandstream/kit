/**
 * The worm's disguise in git history, for `kit triage clone` (src/triage-clone.ts).
 *
 * AI Hulud's commits reuse the previous commit's message and author date (kit-research
 * `ai-hulud-agent-config-worm-vs-kit`), so the commit list on a forge shows nothing new; only the
 * push time gives them away. This reads the newest commits (bounded) and names each one that has
 * its first parent's exact message and author date and touches a file a launcher declares or runs.
 *
 * Read only: `git log` and `git diff-tree` with the pager, fsmonitor and signature display off, so
 * a cloned repository's own `.git/config` cannot make kit run a program. No `.git` at the root
 * means no history read; a shallow clone is read as far as it goes and says so.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

export interface DisguisedCommit {
  commit: string;
  parent: string;
  subject: string;
  /** Author date as git prints it raw: `<epoch> <tz>`. */
  authorDate: string;
  /** The launcher files and scripts it touched. */
  files: string[];
}

export interface HistoryResult {
  status: "read" | "shallow" | "not-a-git-repo" | "unavailable";
  /** Commits read. */
  commits: number;
  disguised: DisguisedCommit[];
}

export type GitRun = (root: string, args: string[]) => string | null;

const SAFE = [
  "--no-pager",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "log.showSignature=false",
  "-c",
  "core.quotepath=off",
];

/** `git <args>` in `root`, its stdout, or null on failure. */
export const runGit: GitRun = (root, args) => {
  const run = spawnSync("git", [...SAFE, "-C", root, ...args], {
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0" },
    timeout: 30_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  return run.status === 0 ? run.stdout : null;
};

interface Entry {
  commit: string;
  parent: string;
  date: string;
  message: string;
}

function parseLog(out: string): Entry[] {
  return out
    .split("\x1e")
    .map((r) => r.replace(/^\n/, ""))
    .filter(Boolean)
    .map((r) => {
      const [commit = "", parents = "", date = "", message = ""] = r.split("\x1f");
      return { commit, parent: parents.split(" ")[0] ?? "", date, message: message.trim() };
    })
    .filter((e) => e.commit.length > 0);
}

/** Commits (from `entries`) whose first parent, also in `entries`, has the same message and author date. */
function lookalikes(entries: Entry[]): Entry[] {
  const byId = new Map(entries.map((e) => [e.commit, e]));
  return entries.filter((e) => {
    const p = byId.get(e.parent);
    return p !== undefined && p.message === e.message && p.date === e.date;
  });
}

/**
 * Up to `limit` newest commits; each that copies its parent's message and author date and touches
 * one of `paths` (POSIX, repo-relative) is returned.
 */
export function disguisedCommits(
  root: string,
  paths: ReadonlySet<string>,
  limit = 50,
  git: GitRun = runGit,
): HistoryResult {
  if (!existsSync(join(root, ".git")))
    return { status: "not-a-git-repo", commits: 0, disguised: [] };
  const log = git(root, [
    "log",
    `-n${limit + 1}`,
    "--date=raw",
    "--format=%H%x1f%P%x1f%ad%x1f%B%x1e",
  ]);
  if (log === null) return { status: "unavailable", commits: 0, disguised: [] };
  const entries = parseLog(log);
  const shallow = (git(root, ["rev-parse", "--is-shallow-repository"]) ?? "").trim() === "true";
  const disguised: DisguisedCommit[] = [];
  for (const e of lookalikes(entries.slice(0, limit + 1))) {
    if (entries.indexOf(e) >= limit) continue;
    const changed = (
      git(root, ["diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", e.commit]) ??
      ""
    )
      .split("\n")
      .filter((f) => paths.has(f));
    if (changed.length === 0) continue;
    disguised.push({
      commit: e.commit,
      parent: e.parent,
      subject: e.message.split("\n")[0] ?? "",
      authorDate: e.date,
      files: changed,
    });
  }
  return {
    status: shallow ? "shallow" : "read",
    commits: Math.min(entries.length, limit),
    disguised,
  };
}
