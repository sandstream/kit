/**
 * Two report-only signals for `kit scope`, read from the branch's diffs (kit-research
 * `human-needs-genie-needs-vs-kit`, F1 and F2):
 *
 *   faked call   in base..head, a non-test file has fewer network-call lines than before and gains
 *                a random pick from a literal collection (`X[Math.floor(Math.random() * n)]`,
 *                `random.choice([...])`, `X[rand.Intn(n)]`, ...);
 *   round trips  per non-test file, blocks of lines a branch commit added, a later one removed and
 *                an even later one added again (first-parent). The net diff cannot see these: a
 *                change undone and redone reads 1.0× growth.
 *
 * Regexes over `git diff -U0`, run through execFile (no shell). No model and no verdict: a line
 * here asks a person to look; only `[review] flag_faked_calls` that a person set fails the run.
 */
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

/** A line that calls the network: JS/TS (fetch, axios, http(s), got, undici), Python, Go. */
export const NETWORK_CALL =
  /\bfetch\(|\baxios[.(]|\bhttps?\.(?:request|get)\(|\bgot(?:\.\w+)?\(|\bundici\b|\brequests\.(?:get|post|put|patch|delete|request)\(|\burllib\b|\bhttp\.(?:Get|Post|PostForm|Head|NewRequest)\(/;

/** A random index into a collection, or a random choice from one. */
export const RANDOM_PICK =
  /\[\s*Math\.floor\(\s*Math\.random\(\)\s*\*|\[\s*(?:crypto\.)?randomInt\(|\brandom\.choice\(|\[\s*rand\.Intn\(/;

/** A collection literal opened on the line: `= [`, `: [`, `:= []T{`, or a literal passed inline. */
const COLLECTION_LITERAL = /(?:=|:|\breturn)\s*\[|:=\s*\[\]\S*\s*\{|\bchoice\(\s*[[(]/;

/** Round-trip lines shorter than this (after trimming) are braces and keywords: not counted. */
const MIN_LINE = 12;

export const SIGNAL_NOTES = [
  "faked call: a non-test file in base..head has fewer network-call lines (fetch, axios, http(s).request/get, got, undici, requests, urllib, Go http.Get/Post) and gains a random pick from a literal collection. It asks a person to look; it does not say the code is a stub.",
  "faked call false positives: legitimate retry jitter that picks from a list, load balancing across endpoints, sampling and mock servers outside test paths trip it, and so does a refactor that moves the call to another file.",
  "faked call false negatives: it is easy to evade (`% list.length`, `Date.now() % n`, one canned response with no randomness, an SDK method the regex does not know). It never proves real calls are made.",
  "round trips: blocks of added lines removed in a later commit and added again in an even later one (first-parent, non-test files, lines of 12+ characters). Alone it is noisy (moves, reformatting, reverts), so it is a count and a mark on a faked call, not a finding.",
];

export interface FakedCall {
  path: string;
  /** The removed network-call lines, trimmed. */
  removed: string[];
  /** The added random-pick lines, trimmed. */
  picks: string[];
  /** Round trips in the same file, when there are any. */
  returned: RoundTripFile | null;
}

export interface RoundTripFile {
  path: string;
  blocks: number;
  lines: number;
  /** Short SHAs of the commits that re-added a block, in order. */
  commits: string[];
}

export interface RoundTrips {
  blocks: number;
  lines: number;
  files: RoundTripFile[];
}

export interface FileHunks {
  path: string;
  /** Each hunk's removed and added lines, in diff order. */
  hunks: { removed: string[]; added: string[] }[];
}

export async function diffU0(cwd: string, from: string, to: string): Promise<string> {
  const args = ["-c", "core.quotePath=false", "diff", "-U0", "--no-renames", "--no-color"];
  const r = await execFileNoThrow("git", [...args, "--no-ext-diff", from, to, "--"], {
    cwd,
    timeout: 60_000,
  });
  if (!r.ok) throw new Error(`git diff failed: ${r.stderr.trim() || "no output"}`);
  return r.stdout;
}

function headerPath(line: string): string | null {
  // git ends a header with a tab when the path holds a space (for GNU patch).
  const raw = line.slice(4).replace(/\t$/, "");
  if (raw === "/dev/null") return null;
  const path = raw.startsWith('"') ? raw.slice(1, -1) : raw;
  return path.replace(/^[ab]\//, "");
}

/** A hunk body line: `-` removed, `+` added (git's `\ No newline` and blank lines are neither). */
function addHunkLine(hunk: FileHunks["hunks"][number] | undefined, line: string): void {
  if (!hunk) return;
  if (line.startsWith("-")) hunk.removed.push(line.slice(1));
  else if (line.startsWith("+")) hunk.added.push(line.slice(1));
}

/** Parse `git diff -U0` into per-file hunks. File headers are only read before a file's first `@@`. */
export function parseDiff(text: string): FileHunks[] {
  const files: FileHunks[] = [];
  let file: FileHunks | null = null;
  let inHeader = false;
  let oldPath: string | null = null;
  for (const line of text.split("\n")) {
    if (line.startsWith("diff --git ")) {
      [inHeader, file, oldPath] = [true, null, null];
    } else if (inHeader && line.startsWith("--- ")) {
      oldPath = headerPath(line);
    } else if (inHeader && line.startsWith("+++ ")) {
      file = { path: headerPath(line) ?? oldPath ?? "", hunks: [] };
      files.push(file);
    } else if (file && line.startsWith("@@")) {
      inHeader = false;
      file.hunks.push({ removed: [], added: [] });
    } else if (!inHeader && file) {
      addHunkLine(file.hunks.at(-1), line);
    }
  }
  return files;
}

/** Signal 1: per non-test file of the net diff. `isTest` is `kit scope`'s TEST_PATH. */
export async function fakedCalls(
  cwd: string,
  base: string,
  head: string,
  isTest: (path: string) => boolean,
  trips: RoundTrips,
): Promise<FakedCall[]> {
  const found: FakedCall[] = [];
  for (const file of parseDiff(await diffU0(cwd, base, head))) {
    if (isTest(file.path)) continue;
    const removed = file.hunks.flatMap((h) => h.removed);
    const added = file.hunks.flatMap((h) => h.added);
    const lost = removed.filter((l) => NETWORK_CALL.test(l));
    const gained = added.filter((l) => NETWORK_CALL.test(l)).length;
    const picks = added.filter((l) => RANDOM_PICK.test(l));
    if (lost.length <= gained || picks.length === 0) continue;
    if (!added.some((l) => COLLECTION_LITERAL.test(l))) continue;
    found.push({
      path: file.path,
      removed: lost.map((l) => l.trim()),
      picks: picks.map((l) => l.trim()),
      returned: trips.files.find((f) => f.path === file.path) ?? null,
    });
  }
  return found;
}

type LineState = "added" | "removed";

/** Count the runs of round-trip lines in one hunk's added block. */
function countRuns(flags: boolean[]): number {
  return flags.filter((flag, i) => flag && !flags[i - 1]).length;
}

/**
 * One hunk of one commit: removed lines that the branch had added become `removed`; an added line
 * that was `removed` is a round trip. Returns a flag per added line.
 */
function replayHunk(lines: Map<string, LineState>, hunk: FileHunks["hunks"][number]): boolean[] {
  for (const text of hunk.removed.map((l) => l.trim())) {
    if (lines.get(text) === "added") lines.set(text, "removed");
  }
  return hunk.added.map((l) => {
    const text = l.trim();
    if (text.length < MIN_LINE) return false;
    const back = lines.get(text) === "removed";
    lines.set(text, "added");
    return back;
  });
}

/** Signal 2: walk the first-parent commits after the base, diffing each against the one before. */
export async function roundTrips(
  cwd: string,
  base: string,
  commits: string[],
  isTest: (path: string) => boolean,
): Promise<RoundTrips> {
  const state = new Map<string, Map<string, LineState>>();
  const perFile = new Map<string, RoundTripFile>();
  let previous = base;
  for (const sha of commits) {
    for (const file of parseDiff(await diffU0(cwd, previous, sha))) {
      if (isTest(file.path)) continue;
      const lines = state.get(file.path) ?? new Map<string, LineState>();
      state.set(file.path, lines);
      const flags = file.hunks.map((hunk) => replayHunk(lines, hunk));
      const blocks = flags.reduce((sum, f) => sum + countRuns(f), 0);
      if (blocks === 0) continue;
      const entry = perFile.get(file.path) ?? { path: file.path, blocks: 0, lines: 0, commits: [] };
      entry.blocks += blocks;
      entry.lines += flags.flat().filter(Boolean).length;
      entry.commits.push(sha.slice(0, 7));
      perFile.set(file.path, entry);
    }
    previous = sha;
  }
  const files = [...perFile.values()];
  return {
    blocks: files.reduce((sum, f) => sum + f.blocks, 0),
    lines: files.reduce((sum, f) => sum + f.lines, 0),
    files,
  };
}
