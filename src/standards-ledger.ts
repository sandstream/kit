/**
 * `kit standards ledger`: every raise and lowering of a frozen value in `.kit-baseline.json`,
 * read from `git log -p` of that file. Read-only and git only: no checkout, no source parsed.
 *
 * A baseline entry names its value after `|` (`src/a.ts|lines=714`,
 * `<id>|ccn=20|length=95`, `src/a.ts|suppressions:eslint=2`). One commit that removes
 * `x|lines=713` and adds `x|lines=714` raised `x|lines` by one. An entry with no `=` value (an
 * identity list such as `standards.complexity`) is only ever added or removed.
 */
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const LEDGER_FILE = ".kit-baseline.json";

export interface LedgerCommit {
  sha: string;
  date: string;
  subject: string;
  /** Number of the pull request that merged the commit, when a merge message names one. */
  pr?: number;
}

export interface LedgerChange extends LedgerCommit {
  /** Entry identity and metric, e.g. `src/flag-surface.ts|lines`. */
  key: string;
  direction: "raise" | "lowering";
  from: number;
  to: number;
}

export interface Ledger {
  file: string;
  /** Commits that added, removed or changed at least one entry. */
  commits: number;
  raises: number;
  lowerings: number;
  added: number;
  removed: number;
  /** Raises and lowerings in commit order, oldest first. */
  changes: LedgerChange[];
}

/** What git prints for `%x00kit-ledger%x00`; a NUL cannot be passed in an argument. */
const SEPARATOR = "\u0000kit-ledger\u0000";
const SEPARATOR_FORMAT = "%x00kit-ledger%x00";

/** `<identity>|<metric>=<n>` pairs of one entry; empty for an entry without a value. */
function metrics(entry: string): [string, number][] {
  const parts = entry.split("|");
  const identity = parts[0]!;
  const values: [string, number][] = [];
  for (const part of parts.slice(1)) {
    const match = /^([^=]+)=(\d+)$/.exec(part);
    if (match) values.push([`${identity}|${match[1]}`, Number(match[2])]);
  }
  return values;
}

/** The JSON string on one `+` or `-` diff line, or undefined for anything else. */
function diffEntry(line: string): { sign: "+" | "-"; entry: string } | undefined {
  const sign = line[0];
  if ((sign !== "+" && sign !== "-") || line.startsWith("+++") || line.startsWith("---")) return;
  const text = line.slice(1).trim().replace(/,$/, "");
  if (!text.startsWith('"') || !text.endsWith('"')) return;
  try {
    const entry: unknown = JSON.parse(text);
    return typeof entry === "string" ? { sign, entry } : undefined;
  } catch {
    return undefined;
  }
}

interface CommitDiff {
  commit: LedgerCommit;
  lines: string[];
}

/** Split `git log -p --format=%x00kit-ledger%x00%H%x09%cs%x09%s` output into commits. */
function splitLog(text: string): CommitDiff[] {
  return text
    .split(SEPARATOR)
    .slice(1)
    .map((block) => {
      const [header = "", ...lines] = block.split("\n");
      const [sha = "", date = "", ...subject] = header.split("\t");
      return { commit: { sha, date, subject: subject.join("\t") }, lines };
    });
}

/** Record one diff line's metrics (or count an unvalued entry addition/removal). */
function recordDiffLine(
  line: string,
  before: Map<string, number>,
  after: Map<string, number>,
): { added: number; removed: number } {
  const found = diffEntry(line);
  if (!found) return { added: 0, removed: 0 };
  const values = metrics(found.entry);
  if (values.length === 0) {
    return found.sign === "+" ? { added: 1, removed: 0 } : { added: 0, removed: 1 };
  }
  const side = found.sign === "+" ? after : before;
  for (const [key, value] of values) side.set(key, Math.max(side.get(key) ?? 0, value));
  return { added: 0, removed: 0 };
}

/** Compare before/after metric maps to produce raises, lowerings, additions and removals. */
function compareMetricMaps(
  commit: LedgerCommit,
  before: Map<string, number>,
  after: Map<string, number>,
): { changes: LedgerChange[]; added: number; removed: number } {
  const changes: LedgerChange[] = [];
  let added = 0;
  let removed = 0;
  for (const [key, to] of after) {
    const from = before.get(key);
    if (from === undefined) {
      added++;
      continue;
    }
    if (to === from) continue;
    const direction = to > from ? "raise" : "lowering";
    changes.push({ ...commit, key, direction, from, to });
  }
  for (const key of before.keys()) if (!after.has(key)) removed++;
  return { changes, added, removed };
}

/** Raises, lowerings, additions and removals of one commit's diff. */
export function diffCommit(diff: CommitDiff): {
  changes: LedgerChange[];
  added: number;
  removed: number;
} {
  const before = new Map<string, number>();
  const after = new Map<string, number>();
  let unvaluedAdded = 0;
  let unvaluedRemoved = 0;
  for (const line of diff.lines) {
    const delta = recordDiffLine(line, before, after);
    unvaluedAdded += delta.added;
    unvaluedRemoved += delta.removed;
  }
  const compared = compareMetricMaps(diff.commit, before, after);
  return {
    changes: compared.changes,
    added: unvaluedAdded + compared.added,
    removed: unvaluedRemoved + compared.removed,
  };
}

/** The pull request number in a merge or squash subject: `Merge pull request #12`, `… (#12)`. */
export function prNumber(subject: string): number | undefined {
  const match = /^Merge pull request #(\d+)\b/.exec(subject) ?? /\(#(\d+)\)\s*$/.exec(subject);
  return match ? Number(match[1]) : undefined;
}

async function git(cwd: string, args: string[]): Promise<string> {
  const result = await execFileNoThrow("git", args, { cwd, maxBuffer: 256 * 1024 * 1024 });
  if (!result.ok) throw new Error(`git ${args[0]} failed: ${result.stderr.trim()}`);
  return result.stdout;
}

/**
 * The pull request that merged a commit: the oldest merge on HEAD's first-parent line that has
 * the commit as an ancestor, when its message names a PR.
 */
async function mergedBy(
  cwd: string,
  commit: LedgerCommit,
  mainline: () => Promise<Set<string>>,
): Promise<number | undefined> {
  const own = prNumber(commit.subject);
  if (own !== undefined) return own;
  const merges = await git(cwd, [
    "log",
    "--ancestry-path",
    "--merges",
    "--format=%H%x09%s",
    `${commit.sha}..HEAD`,
  ]);
  const line = await mainline();
  let found: number | undefined;
  // Newest first: the last mainline merge listed is the oldest, the one that merged the commit.
  for (const row of merges.split("\n")) {
    const [sha = "", ...subject] = row.split("\t");
    if (sha && line.has(sha)) found = prNumber(subject.join("\t"));
  }
  return found;
}

/** Read the ledger of `.kit-baseline.json` in the repository at `cwd`, oldest commit first. */
export async function readLedger(cwd: string = process.cwd()): Promise<Ledger> {
  const log = await git(cwd, [
    "log",
    "--reverse",
    "-p",
    "--no-color",
    "--no-ext-diff",
    "--unified=0",
    `--format=${SEPARATOR_FORMAT}%H%x09%cs%x09%s`,
    "--",
    LEDGER_FILE,
  ]);
  const ledger: Ledger = {
    file: LEDGER_FILE,
    commits: 0,
    raises: 0,
    lowerings: 0,
    added: 0,
    removed: 0,
    changes: [],
  };
  let mainline: Set<string> | undefined;
  const firstParentMerges = async () =>
    (mainline ??= new Set(
      (await git(cwd, ["log", "--first-parent", "--merges", "--format=%H", "HEAD"])).split("\n"),
    ));
  for (const diff of splitLog(log)) {
    const { changes, added, removed } = diffCommit(diff);
    if (!changes.length && !added && !removed) continue;
    ledger.commits++;
    if (changes.length) {
      const pr = await mergedBy(cwd, diff.commit, firstParentMerges);
      for (const change of changes) if (pr !== undefined) change.pr = pr;
    }
    ledger.changes.push(...changes);
    ledger.added += added;
    ledger.removed += removed;
  }
  ledger.raises = ledger.changes.filter((c) => c.direction === "raise").length;
  ledger.lowerings = ledger.changes.length - ledger.raises;
  return ledger;
}

/** Changes grouped by key, keys in order of their first change, each key's changes oldest first. */
export function byKey(changes: LedgerChange[]): Map<string, LedgerChange[]> {
  const keys = new Map<string, LedgerChange[]>();
  for (const change of changes) {
    const list = keys.get(change.key) ?? [];
    list.push(change);
    keys.set(change.key, list);
  }
  return keys;
}
