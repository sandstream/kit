/**
 * Which shared entries a person has had the chance to review. The shared tier is reviewed like
 * code, but recall read the working copy, so an entry an agent had just written, or a rule it had
 * just edited, was shown to the next agent before anyone saw it (kit-research
 * `hostile-model-vs-kit`). Reviewed means: the same entry is on the remote's default branch.
 *
 * The answer never comes from the entry itself or from its `provenance`, which its writer chooses.
 * A local branch does not count either, since an agent can commit to it. A process with the same
 * user can still move the remote-tracking ref; that is the same boundary as for the private store.
 */
import { execFileSync } from "node:child_process";
import { safeGitArgs } from "../utils/git-args.js";

/** Relative to the project folder; git takes `/` on every platform. */
const TIER = "./.kit/shared/memory.jsonl";

function git(root: string, args: string[]): string | null {
  try {
    return execFileSync("git", safeGitArgs(args, { cwd: root }), {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
      maxBuffer: 32 * 1024 * 1024,
    }).trim();
  } catch {
    return null;
  }
}

/** The commit of the remote's default branch, or null when this checkout knows none. */
function remoteDefault(root: string): string | null {
  const refs = ["HEAD", "main", "master"].map((name) => `refs/remotes/origin/${name}`);
  const listed = git(root, ["for-each-ref", "--format=%(refname) %(objectname)", ...refs]) ?? "";
  const commits = new Map(listed.split("\n").map((l) => l.split(" ") as [string, string]));
  return refs.map((ref) => commits.get(ref)).find(Boolean) ?? null;
}

/** The entries of a JSONL text, each with the text it is compared by (so line endings don't count). */
export function parseEntries<T extends object>(text: string): T[] {
  return text.split("\n").flatMap((line) => {
    try {
      const entry: unknown = JSON.parse(line);
      return entry !== null && typeof entry === "object" ? [entry as T] : [];
    } catch {
      return []; // an empty or malformed line: keep the rest readable
    }
  });
}

export interface ReviewedTier<T> {
  /** False when there is no remote default branch to compare with, so nothing can be said. */
  known: boolean;
  has(entry: T): boolean;
  /** Reviewed entries this checkout started from: one that is gone was changed or removed here. */
  base: T[];
}

/** What two commits hold never changes, so a prompt hook that asks again pays for no more git calls. */
const compared = new Map<string, { keys: Set<string>; base: object[] }>();

function compare(root: string, main: string): { keys: Set<string>; base: object[] } {
  const head = git(root, ["rev-parse", "--verify", "--quiet", "HEAD"]) ?? "";
  const key = [root, main, head].join("\n");
  const known = compared.get(key);
  if (known) return known;
  // A file that is not on that branch reads as empty: nothing in it has been reviewed.
  const at = (commit: string) => parseEntries(git(root, ["show", `${commit}:${TIER}`]) ?? "");
  const start = head && git(root, ["merge-base", head, main]);
  const base = start ? at(start) : [];
  const keys = new Set([...at(main), ...base].map((entry) => JSON.stringify(entry)));
  compared.set(key, { keys, base });
  return { keys, base };
}

export function reviewedTier<T extends object>(root: string): ReviewedTier<T> {
  const main = remoteDefault(root);
  if (main === null) return { known: false, has: () => false, base: [] };
  const { keys, base } = compare(root, main);
  return { known: true, has: (entry) => keys.has(JSON.stringify(entry)), base: base as T[] };
}

/** Said once above a list when kit cannot compare; per entry it would only be noise. */
export const REVIEW_UNKNOWN =
  "kit cannot tell which are reviewed: this checkout has no remote default branch";
