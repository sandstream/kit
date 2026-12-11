/**
 * A padded line: code that sits after 200 or more spaces or tabs on one line of a JS, TS or JSON
 * file, so an editor that does not wrap shows the line as empty or ending early. It is how a
 * backdoor hides in a build config (kit-research `stayclean-vs-kit`: `module.exports = {};`, 400
 * spaces, then the payload). Formatted code never needs a run that long.
 *
 * Read as data, bounded, deterministic. Minified files (`*.min.*`, `*-min.*`, `*.bundle.*`),
 * `dist/` and other build output, `node_modules/` and `.git/` are not read: they are generated or
 * installed and can hold long runs.
 * Used by `kit check` (a warning row) and `kit triage skill` (printed beside the score).
 */
import {
  closeSync,
  fstatSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  type Dirent,
} from "node:fs";
import { join, relative, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";

/** The shortest run of spaces or tabs before code that counts as padding. */
const MIN_RUN = 200;
const PADDED = new RegExp(`[ \\t]{${MIN_RUN},}\\S`);
const READ_FILE = /\.(?:[cm]?[jt]sx?|json[c5]?)$/i;
const MINIFIED = /(?:[.-]min|\.bundle)\.[^./]+$/i;
/** `dist/` and the other generated output trees (`check-code-guardrails.ts` skips the same reports). */
const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
  "playwright-report",
  "test-results",
  "blob-report",
  "storybook-static",
]);
const MAX_FILES = 20_000;
const MAX_DEPTH = 16;
const MAX_BYTES = 4 * 1024 * 1024;
const SHOWN = 5;

export interface PaddedLineScan {
  /** Repo-relative `/` paths, each with the 1-based lines that hold padding. */
  hits: { file: string; lines: number[] }[];
  files: number;
  /** Paths not read (over the size limit, unreadable) and walk limits reached. */
  gaps: string[];
}

function paddedLineNumbers(text: string): number[] {
  const out: number[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) if (PADDED.test(lines[i]!)) out.push(i + 1);
  return out;
}

/** Read through one descriptor, so the size checked is the size of the file read. */
function readBounded(abs: string): string | { gap: string } {
  let fd: number;
  try {
    fd = openSync(abs, "r");
  } catch {
    return { gap: "unreadable" };
  }
  try {
    if (fstatSync(fd).size > MAX_BYTES) return { gap: `over ${MAX_BYTES / 1024 / 1024} MB` };
    return readFileSync(fd, "utf8");
  } catch {
    return { gap: "unreadable" };
  } finally {
    closeSync(fd);
  }
}

function readOne(root: string, abs: string, scan: PaddedLineScan): void {
  const file = relative(root, abs).split(sep).join("/");
  const text = readBounded(abs);
  if (typeof text !== "string") {
    scan.gaps.push(`${file} (${text.gap})`);
    return;
  }
  scan.files++;
  const lines = paddedLineNumbers(text);
  if (lines.length) scan.hits.push({ file, lines });
}

/** Walk `root` (a directory) and report every padded line in the files it reads. */
export function scanPaddedLines(root: string): PaddedLineScan {
  const scan: PaddedLineScan = { hits: [], files: 0, gaps: [] };
  visitDir(root, root, 0, scan);
  scan.hits.sort((a, b) => a.file.localeCompare(b.file));
  return scan;
}

/** Read the files under `dir`, down to `MAX_DEPTH` and up to `MAX_FILES`. */
function visitDir(root: string, dir: string, depth: number, scan: PaddedLineScan): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    scan.gaps.push(`${relative(root, dir) || "."} (cannot list)`);
    return;
  }
  for (const entry of entries) if (!visitEntry(root, dir, entry, depth, scan)) return;
}

/** Visit one directory entry; false when the file limit is reached, which ends this directory. */
function visitEntry(
  root: string,
  dir: string,
  entry: Dirent,
  depth: number,
  scan: PaddedLineScan,
): boolean {
  const abs = join(dir, entry.name);
  if (entry.isDirectory()) {
    if (SKIP_DIRS.has(entry.name)) return true;
    if (depth >= MAX_DEPTH) scan.gaps.push(`${relative(root, abs)} (depth limit)`);
    else visitDir(root, abs, depth + 1, scan);
    return true;
  }
  if (!entry.isFile() || !READ_FILE.test(entry.name) || MINIFIED.test(entry.name)) return true;
  if (scan.files >= MAX_FILES) {
    scan.gaps.push("file limit reached");
    return false;
  }
  readOne(root, abs, scan);
  return true;
}

function named(scan: PaddedLineScan): string {
  const shown = scan.hits
    .slice(0, SHOWN)
    .map((h) => `${h.file}:${h.lines.slice(0, 3).join(",")}${h.lines.length > 3 ? ",…" : ""}`)
    .join(", ");
  return shown + (scan.hits.length > SHOWN ? `, +${scan.hits.length - SHOWN} more` : "");
}

/** The `kit check` row: a warning that counts and names the files, or a pass. */
export function checkPaddedLines(root: string): SecurityCheckResult {
  const scan = scanPaddedLines(root);
  const name = "padded line";
  const gap = scan.gaps.length
    ? `; not read: ${scan.gaps.slice(0, 3).join(", ")}${scan.gaps.length > 3 ? ", …" : ""}`
    : "";
  if (scan.hits.length === 0) {
    return {
      category: "exposure",
      name,
      status: "pass",
      detail: `no code after ${MIN_RUN}+ spaces or tabs in ${scan.files} JS/TS/JSON file(s)${gap}`,
    };
  }
  return {
    category: "exposure",
    name,
    status: "warn",
    severity: "medium",
    hasFindings: true,
    detail: `${scan.hits.length} JS/TS/JSON file(s) hide code after ${MIN_RUN}+ spaces or tabs on a line, off-screen in an editor that does not wrap: ${named(scan)}${gap}`,
    files: scan.hits.map((h) => h.file),
    suggestion:
      "Turn on line wrapping and read what follows the padding; formatted code never needs it",
  };
}

/** The lines `kit triage skill` prints for a local skill directory, or null when none apply. */
export function paddedLineTriageLines(target: string): string[] | null {
  try {
    if (!statSync(target).isDirectory()) return null;
  } catch {
    return null;
  }
  const scan = scanPaddedLines(target);
  if (scan.hits.length === 0) return null;
  return [
    `Padded lines (code after ${MIN_RUN}+ spaces or tabs, off-screen in an editor):`,
    `  ! ${scan.hits.length} JS/TS/JSON file(s): ${named(scan)}`,
    "  The score and verdict above do not count these. Read each line past its padding.",
  ];
}
