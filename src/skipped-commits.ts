/**
 * The bypass log (`.kit-skipped-commits.jsonl`) is append-only: the post-commit
 * detector writes one line per commit that skipped the pre-commit hook, and nothing
 * ever removes a line. That is right for an audit trail and wrong for a counter —
 * a squash-merge keeps the change and discards the commit, so the recorded sha ends
 * up in no ref at all while the banner keeps reporting it. Three such entries sat in
 * this repo's own log, counted on every `kit` invocation, describing commits that no
 * longer exist in any branch, tag or remote.
 *
 * So an entry is set aside only when it can be DISPROVED: the object is present and
 * no ref contains it. Anything unverifiable — a log carried between clones, an object
 * gc'd away, a directory that is not a git repo — stays counted. A bypass we cannot
 * check is not a bypass we can dismiss, and this banner is the only place a
 * `--no-verify` becomes visible after the fact.
 */
import { execFileSync } from "node:child_process";

/**
 * Reflog messages that mean "this sha was created by replaying an existing commit".
 *
 * Deliberately NOT `rebase (finish)` or `rebase (start)`: those name where the branch ended up, so
 * matching them would excuse a genuine `--no-verify` commit that happened to be the tip when
 * someone rebased. `revert` is absent too — a revert is an ordinary commit and runs the hooks.
 */
export const CREATING_REPLAY_MESSAGE =
  // The word boundary sits inside each alternative on purpose: `\b` after `\)` never matches,
  // since both `)` and the `:` that follows are non-word characters — the first version of this
  // regex silently matched nothing at all, and the test caught it.
  /^(rebase(\s+-i)?\s+\((pick|squash|fixup|reword|edit)\)|cherry-pick\b|am\b)/;

export interface SkippedCommitEntry {
  timestamp: string;
  sha: string;
  reason: string;
  user?: string;
}

interface LocatedSkippedCommitEntry extends SkippedCommitEntry {
  sourceLine: number;
}

/**
 * Reachability questions asked of the repository, injected so the classification rule
 * can be tested without building a git fixture for every case.
 */
export interface ReachabilityProbe {
  /** Is this sha a commit object present in the store? */
  resolves(sha: string): boolean;
  /** Does at least one ref or HEAD reach it? Null means Git cannot tell. */
  containedByAnyRef(sha: string): boolean | null;
  /**
   * Was this commit CREATED by a replay (rebase pick/squash/fixup/reword, cherry-pick, am)?
   *
   * Answered from the reflog, which records the operation that produced each sha. Only the
   * messages that create a commit count: `rebase (finish)` names the branch tip afterwards, so a
   * genuine `--no-verify` commit at the tip of a branch someone then rebased would be excused by
   * it — downgrading a real bypass, which is the one error this must not make.
   *
   * Unknown answers `false`: a reflog expires (30–90 days), and an entry we cannot classify stays
   * counted, the same direction the rest of this module takes.
   */
  createdByReplay(sha: string): boolean;
}

/**
 * Read the JSONL log. Malformed lines are skipped rather than fatal: the writer is a
 * shell hook appending under `|| true`, so a truncated line must not blind the banner
 * to the entries around it.
 */
/**
 * Reasons the post-commit detector writes for a replay rather than a bypass. Recorded rather than
 * dropped: the log is an audit trail, and "this commit was replayed" is a fact worth keeping — it
 * just is not a finding.
 */
const REPLAY_REASONS = new Set(["replayed"]);

export function parseSkippedCommits(content: string): SkippedCommitEntry[];
export function parseSkippedCommits(
  content: string,
  options: { sourceLines: true },
): LocatedSkippedCommitEntry[];
export function parseSkippedCommits(
  content: string,
  options?: { sourceLines: true },
): SkippedCommitEntry[] {
  const entries: (SkippedCommitEntry | LocatedSkippedCommitEntry)[] = [];
  const lines = content.split("\n");
  for (let index = 0; index < lines.length; index++) {
    const trimmed = lines[index].trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as Partial<SkippedCommitEntry>;
      if (typeof parsed.sha !== "string" || !parsed.sha) continue;
      const entry: SkippedCommitEntry = {
        timestamp: typeof parsed.timestamp === "string" ? parsed.timestamp : "",
        sha: parsed.sha,
        reason: typeof parsed.reason === "string" ? parsed.reason : "unknown",
        user: typeof parsed.user === "string" ? parsed.user : undefined,
      };
      entries.push(options?.sourceLines ? { ...entry, sourceLine: index + 1 } : entry);
    } catch {
      /* malformed line — best-effort log, keep reading */
    }
  }
  return entries;
}

/**
 * Split the log into entries still reachable from some ref (`live`) and entries the
 * repository can prove landed nowhere (`orphaned`). Unverifiable entries land in
 * `live` — see the file header for why that direction is the safe one.
 */
export function partitionSkippedCommits<Entry extends SkippedCommitEntry>(
  entries: Entry[],
  probe?: ReachabilityProbe,
): {
  live: Entry[];
  orphaned: Entry[];
  replayed: Entry[];
  incomplete: boolean;
} {
  const live: Entry[] = [];
  const orphaned: Entry[] = [];
  const replayed: Entry[] = [];
  let incomplete = false;
  for (const entry of entries) {
    // A replay is not a bypass, whether the hook already knew that when it wrote the line (newer
    // installs) or the reflog can still prove it (entries written before the hook was fixed).
    if (REPLAY_REASONS.has(entry.reason) || probe?.createdByReplay(entry.sha)) {
      replayed.push(entry);
      continue;
    }
    const reachable = probe?.containedByAnyRef(entry.sha);
    if (reachable === false && probe?.resolves(entry.sha)) orphaned.push(entry);
    else live.push(entry);
    if (reachable == null) incomplete = true;
  }
  return { live, orphaned, replayed, incomplete };
}

const FULL_OBJECT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;

/**
 * A probe backed by git in `cwd`. Reachability comes from a single `rev-list` walk
 * rather than one `git` call per entry. A failed walk cannot disprove reachability.
 */
export function gitReachabilityProbe(cwd: string): ReachabilityProbe {
  const git = (args: string[]): string | null => {
    try {
      return execFileSync("git", ["-C", cwd, ...args], {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 5_000,
        env: {
          ...process.env,
          GIT_ALLOW_PROTOCOL: "",
          GIT_NO_LAZY_FETCH: "1",
          GIT_TERMINAL_PROMPT: "0",
        },
      });
    } catch {
      return null;
    }
  };

  let reachable: Set<string> | null | undefined;
  const reachableSet = (): Set<string> | null => {
    if (reachable !== undefined) return reachable;
    // Require a complete walk including detached HEAD before ruling out reachability.
    const out = git(["rev-list", "--all", "HEAD"]);
    const ids = out?.trim().split(/\r?\n/);
    reachable = ids?.every((id) => FULL_OBJECT_ID.test(id)) ? new Set(ids) : null;
    return reachable;
  };
  let fullHistory: boolean | undefined;

  // The log stores full shas, but a hand-edited or abbreviated one must not be read as
  // "absent from the reachable set" and thereby pruned.
  const resolved = new Map<string, string | null>();
  const fullSha = (sha: string): string | null => {
    if (!/^[a-f0-9]{4,64}$/i.test(sha)) return null;
    const cached = resolved.get(sha);
    if (cached !== undefined) return cached;
    const out = git(["rev-parse", "--verify", "--quiet", "--end-of-options", `${sha}^{commit}`]);
    const id = out?.trim();
    const value = id && FULL_OBJECT_ID.test(id) ? id : null;
    resolved.set(sha, value);
    return value;
  };

  // Shas the reflog says were CREATED by a replay. One walk, cached: `git reflog --all` is a
  // single call, and the alternative is one call per logged entry.
  let replayed: Set<string> | null = null;
  const replayedSet = (): Set<string> => {
    if (replayed) return replayed;
    const out = git(["reflog", "--all", "--format=%H %gs"]) ?? "";
    const set = new Set<string>();
    for (const line of out.split("\n")) {
      const space = line.indexOf(" ");
      if (space <= 0) continue;
      const sha = line.slice(0, space);
      const message = line.slice(space + 1);
      if (CREATING_REPLAY_MESSAGE.test(message)) set.add(sha);
    }
    replayed = set;
    return replayed;
  };

  return {
    resolves: (sha) => fullSha(sha) !== null,
    containedByAnyRef: (sha) => {
      const full = fullSha(sha);
      if (!full) return null;
      const refs = reachableSet();
      if (!refs) return null;
      if (refs.has(full)) return true;
      fullHistory ??= git(["rev-parse", "--is-shallow-repository"])?.trim() === "false";
      return fullHistory ? false : null;
    },
    createdByReplay: (sha) => {
      const full = fullSha(sha);
      return full !== null && replayedSet().has(full);
    },
  };
}
