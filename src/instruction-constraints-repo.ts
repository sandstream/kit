/**
 * The repository half of instruction constraints: does the code a rule line names still exist,
 * and which rule lines did the working tree drop since `HEAD`.
 *
 * Every read is bounded: the tree listing by entry count, the text search by file count, file
 * size and total bytes, and each git call by a timeout and an output cap. git is only read
 * (`diff`, `cat-file`, `grep`, `log`, `check-ignore`), never written. A bound reached or a git call
 * that failed is reported as an incomplete scan, never as a clean one.
 */
import { spawnSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync,
} from "node:fs";
import { isAbsolute, join, posix, relative, sep } from "node:path";
import {
  discoverInstructionFiles,
  isInstructionFile,
  readInstructionFile,
} from "./instruction-scan-files.js";
import {
  constraintRefs,
  isConstraintLine,
  ruleChanges,
  type ConstraintRef,
  type RuleChange,
} from "./instruction-constraints.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const SKIPPED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "target",
  "coverage",
  "vendor",
  ".next",
  ".venv",
  "venv",
  "__pycache__",
]);
const MAX_ENTRIES = 50_000;
const MAX_SEARCH_FILES = 20_000;
const MAX_SEARCH_FILE_BYTES = 1_000_000;
const MAX_SEARCH_BYTES = 64_000_000;
const MAX_HISTORY_LOOKUPS = 100;
const GIT_TIMEOUT_MS = 15_000;
const GIT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const PROSE = /\.(md|mdc|markdown|txt|rst)$/i;

interface Git {
  ok: boolean;
  /** git ran and said "nothing" (exit 1 for grep and check-ignore). */
  none: boolean;
  out: string;
}

function git(root: string, args: string[], input?: string): Git {
  const env = { ...process.env };
  for (const key of [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
  ])
    delete env[key];
  const r = spawnSync(
    "git",
    ["-C", root, "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", ...args],
    {
      input,
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: 8 * 1024 * 1024,
      windowsHide: true,
      env: {
        ...env,
        GIT_ALLOW_PROTOCOL: "",
        GIT_NO_LAZY_FETCH: "1",
        GIT_NO_REPLACE_OBJECTS: "1",
        GIT_OPTIONAL_LOCKS: "0",
        GIT_TERMINAL_PROMPT: "0",
      },
    },
  );
  if (r.error || r.status !== 0) return { ok: false, none: !r.error && r.status === 1, out: "" };
  try {
    return { ok: true, none: false, out: utf8.decode(r.stdout) };
  } catch {
    return { ok: false, none: false, out: "" };
  }
}

function headRevision(root: string): string | undefined {
  const revision = git(root, ["rev-parse", "--verify", "-q", "HEAD^{commit}"]).out.trim();
  return GIT_ID.test(revision) ? revision : undefined;
}

// --- The tree ---------------------------------------------------------------------------------

interface TreeIndex {
  /** Repository-relative paths with `/`, files only. */
  files: string[];
  complete: boolean;
}

/** List the files under `root`, skipping VCS, dependency and build directories. */
function listTree(root: string): TreeIndex {
  const files: string[] = [];
  let seen = 0;
  let complete = true;
  const visit = (abs: string, rel: string): void => {
    let entries;
    try {
      entries = readdirSync(abs, { withFileTypes: true });
    } catch {
      complete = false;
      return;
    }
    for (const e of entries) {
      if (++seen > MAX_ENTRIES) {
        complete = false;
        return;
      }
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIPPED_DIRS.has(e.name)) visit(join(abs, e.name), childRel);
      } else files.push(childRel);
    }
  };
  visit(root, "");
  return { files, complete };
}

const isDir = (abs: string): boolean => {
  try {
    return statSync(abs).isDirectory();
  } catch {
    return false;
  }
};

/** Where a path token resolves: next to the instruction file, at the root, or anywhere by suffix. */
function resolvesPath(root: string, from: string, probe: string, index: TreeIndex): boolean {
  const parts = probe.split("/");
  if (existsSync(join(root, ...from.split("/").filter(Boolean), ...parts))) return true;
  if (existsSync(join(root, ...parts))) return true;
  if (!probe.includes("/")) return index.files.some((f) => posix.basename(f) === probe);
  return index.files.some((f) => f.endsWith(`/${probe}`) || f.startsWith(`${probe}/`));
}

/**
 * An extensionless token with a separator (`owner/repo`, `release/v1`) is a repository path only
 * when its first segment exists next to the instruction file or at the root.
 */
function looksLikeRepoPath(root: string, from: string, probe: string): boolean {
  if (/\.[A-Za-z0-9]+$/.test(probe) || probe.startsWith(".")) return true;
  const first = probe.split("/")[0]!;
  return isDir(join(root, ...from.split("/").filter(Boolean), first)) || isDir(join(root, first));
}

function readHead(path: string, limit: number): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buf = Buffer.alloc(limit + 1);
    const n = readSync(fd, buf, 0, buf.length, 0);
    if (n > limit || buf.subarray(0, Math.min(n, 4096)).includes(0)) return null;
    return buf.subarray(0, n).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Which of `probes` occur in the tree's code and config files: not prose (`.md`, `.txt`) and not
 * an instruction file, whose own rule lines would otherwise make every token "present".
 */
function searchCode(
  root: string,
  index: TreeIndex,
  probes: Set<string>,
  exclude: ReadonlySet<string>,
): { found: Set<string>; complete: boolean } {
  const found = new Set<string>();
  const pending = new Set(probes);
  let files = 0;
  let bytes = 0;
  for (const rel of index.files) {
    if (pending.size === 0) break;
    if (PROSE.test(rel) || exclude.has(rel)) continue;
    if (++files > MAX_SEARCH_FILES || bytes > MAX_SEARCH_BYTES) return { found, complete: false };
    const text = readHead(join(root, ...rel.split("/")), MAX_SEARCH_FILE_BYTES);
    if (text === null) continue;
    bytes += text.length;
    for (const p of pending) {
      if (text.includes(p)) {
        found.add(p);
        pending.delete(p);
      }
    }
  }
  return { found, complete: index.complete };
}

/** The probes that occur in `HEAD`'s files other than Markdown. Null when git could not answer. */
function headHas(root: string, probes: string[]): Set<string> | null {
  if (probes.length === 0) return new Set();
  const args = ["grep", "-F", "-o", "-h", "-I", "--no-color"];
  for (const p of probes) args.push("-e", p);
  const r = git(root, [...args, "HEAD", "--", ".", ":(exclude)*.md", ":(exclude)*.mdc"]);
  if (r.none) return new Set();
  if (!r.ok) return null;
  return new Set(r.out.split(/\r?\n/).filter(Boolean));
}

function ignoredPaths(root: string, paths: string[]): Set<string> {
  if (paths.length === 0) return new Set();
  const r = git(root, ["check-ignore", "--stdin"], paths.join("\n") + "\n");
  return new Set(r.out.split(/\r?\n/).filter(Boolean));
}

// --- Part a: rule lines naming code that is gone ----------------------------------------------

export interface DanglingRef extends ConstraintRef {
  /** `missing`: not in the tree; `removed`: in `HEAD`, not in the tree; `deleted`: in git history. */
  evidence: "missing" | "removed" | "deleted";
}

export interface ConstraintScan {
  files: number;
  ruleLines: number;
  refs: ConstraintRef[];
  /** Tokens looked up (paths that are repository paths, identifiers, env vars). */
  checked: number;
  dangling: DanglingRef[];
  /** What was not fully read or answered, for the row. */
  incomplete: string[];
}

interface Lookup {
  root: string;
  index: TreeIndex;
  git: boolean;
  incomplete: string[];
}

/** A placeholder segment such as `NNNN_slug.sql` or `XXX.md`: a naming pattern, not a file. */
const PLACEHOLDER = /([A-Z])\1{2,}/;
const dirOf = (file: string): string => (posix.dirname(file) === "." ? "" : posix.dirname(file));

/** The repository paths a token may mean: next to the instruction file, then from the root. */
const candidates = (r: ConstraintRef): string[] => [
  ...new Set([posix.join(dirOf(r.file) || ".", r.probe), r.probe]),
];

function parentExists(root: string, paths: string[]): boolean {
  return paths.some((p) => isDir(join(root, ...posix.dirname(p).split("/"))));
}

interface PathBudget {
  ignored: Set<string>;
  lookups: number;
}

/**
 * Why a missing path token names code that is gone, or null. Once committed and now deleted is
 * evidence under any rule word. Never committed counts only for a rule that requires the path
 * ("always run `scripts/sync.sh`") inside a directory that exists: "never commit
 * `config/secrets.yml`" is obeyed when the file is absent, and a bare `routes.txt` is often a file
 * the agent is told to write.
 */
function pathEvidence(r: ConstraintRef, ctx: Lookup, budget: PathBudget): DanglingRef | null {
  const paths = candidates(r);
  if (paths.some((p) => budget.ignored.has(p))) return null;
  if (ctx.git && ++budget.lookups <= MAX_HISTORY_LOOKUPS) {
    const log = git(ctx.root, ["log", "-1", "--format=%h", "HEAD", "--", ...paths]);
    if (log.ok && log.out.trim()) return { ...r, evidence: "deleted" };
  } else if (ctx.git && budget.lookups === MAX_HISTORY_LOOKUPS + 1) {
    ctx.incomplete.push(`history lookups over ${MAX_HISTORY_LOOKUPS}`);
  }
  const required = !r.prohibitive && r.probe.includes("/");
  return required && parentExists(ctx.root, paths) ? { ...r, evidence: "missing" } : null;
}

function danglingPaths(refs: ConstraintRef[], ctx: Lookup): DanglingRef[] {
  const missing = refs.filter(
    (r) =>
      !PLACEHOLDER.test(r.probe) &&
      looksLikeRepoPath(ctx.root, dirOf(r.file), r.probe) &&
      !resolvesPath(ctx.root, dirOf(r.file), r.probe, ctx.index),
  );
  const all = [...new Set(missing.flatMap(candidates))];
  const budget: PathBudget = {
    ignored: ctx.git ? ignoredPaths(ctx.root, all) : new Set(),
    lookups: 0,
  };
  return missing.flatMap((r) => pathEvidence(r, ctx, budget) ?? []);
}

/**
 * Names (identifiers, env vars) the code search did not find. A name counts as gone only when
 * `HEAD`'s code still has it: an absent `NewGuid` under "never" is the rule obeyed, and an absent
 * `SubdomainScan` under "only" is usually another tool's name. So a name removed in an earlier
 * commit is not found; the check is meant to run before a commit, as `kit check` does.
 */
function danglingNames(refs: ConstraintRef[], ctx: Lookup, exclude: Set<string>): DanglingRef[] {
  if (refs.length === 0) return [];
  const search = searchCode(ctx.root, ctx.index, new Set(refs.map((r) => r.probe)), exclude);
  if (!search.complete) ctx.incomplete.push("code search bound reached");
  const absent = refs.filter((r) => !search.found.has(r.probe));
  if (absent.length === 0 || !ctx.git) return [];
  const head = headHas(ctx.root, [...new Set(absent.map((r) => r.probe))]);
  if (head === null) ctx.incomplete.push("git grep HEAD did not answer");
  return absent.flatMap((r) =>
    head?.has(r.probe) ? [{ ...r, evidence: "removed" as const }] : [],
  );
}

/** Part a over kit's instruction-file list under `root`. */
export function scanConstraints(root: string): ConstraintScan {
  const discovery = discoverInstructionFiles(root);
  const incomplete = discovery.coverageGaps.map((g) => `${g.path} (${g.reason})`);
  const refs: ConstraintRef[] = [];
  let ruleLines = 0;
  for (const file of discovery.files) {
    const text = readInstructionFile(join(root, ...file.split("/")));
    if (text === null) {
      incomplete.push(`${file} (unread)`);
      continue;
    }
    ruleLines += text.split(/\r?\n/).filter(isConstraintLine).length;
    refs.push(...constraintRefs(file, text));
  }
  const ctx: Lookup = {
    root,
    index: listTree(root),
    git: headRevision(root) !== undefined,
    incomplete,
  };
  if (!ctx.index.complete) incomplete.push(`tree listing over ${MAX_ENTRIES} entries`);
  const paths = refs.filter((r) => r.kind === "path");
  const names = refs.filter((r) => r.kind !== "path");
  const dangling = [
    ...danglingPaths(paths, ctx),
    ...danglingNames(names, ctx, new Set(discovery.files)),
  ].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  return {
    files: discovery.files.length,
    ruleLines,
    refs,
    checked: refs.length,
    dangling,
    incomplete,
  };
}

// --- Part b: rule lines removed or weakened since HEAD ----------------------------------------

export type HeadComparison = {
  changedFiles: string[];
  changes: RuleChange[];
  incomplete: string[];
} & ({ compared: false } | { compared: true; revision: string; prefix: string });

type ChangedPath = { file: string; mode: string; blob: string };

function readChangedPaths(raw: string): ChangedPath[] | undefined {
  if (!raw) return [];
  const pairs = raw.split("\0");
  if (pairs.pop() !== "" || pairs.length % 2 !== 0) return undefined;
  const changed: ChangedPath[] = [];
  for (let i = 0; i < pairs.length; i += 2) {
    const header = /^:([0-7]{6}) [0-7]{6} ([a-f0-9]+) [a-f0-9]+ [MDT]$/.exec(pairs[i]);
    const file = pairs[i + 1];
    if (!header || !GIT_ID.test(header[2]) || !file) return undefined;
    changed.push({ file, mode: header[1], blob: header[2] });
  }
  return changed;
}

/** Null means absent. Undefined means Kit could not read a regular in-tree text file. */
function workingInstruction(root: string, file: string): string | null | undefined {
  const parts = file.split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) return undefined;
  if (process.platform === "win32" && parts.some((part) => /[\\:<>"|?*]|[. ]$/.test(part))) {
    return undefined;
  }
  const path = join(root, ...parts);
  let entry;
  try {
    entry = lstatSync(path, { bigint: true });
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? null : undefined;
  }
  try {
    if (!entry.isFile()) return undefined;
    const canonical = realpathSync(path);
    const fromRoot = relative(realpathSync(root), canonical);
    if (isAbsolute(fromRoot) || fromRoot.split(sep)[0] === "..") return undefined;
    const bytes = readRegularFileBytesIfPresent(canonical, MAX_SEARCH_FILE_BYTES, entry);
    if (!bytes || bytes.includes(0) || realpathSync(path) !== canonical) return undefined;
    return utf8.decode(bytes);
  } catch {
    return undefined;
  }
}

/** Part b: compare the unchanged commit's rule lines with each changed working file. */
export function compareWithHead(root: string): HeadComparison {
  const revision = headRevision(root);
  if (!revision) return { compared: false, changedFiles: [], changes: [], incomplete: [] };
  const scope = git(root, ["rev-parse", "--show-prefix"]);
  const prefix = scope.out.replace(/\r?\n$/, "");
  if (!scope.ok || !scope.out.endsWith("\n") || (prefix && !prefix.endsWith("/"))) {
    return {
      compared: true,
      revision,
      prefix: "",
      changedFiles: [],
      changes: [],
      incomplete: ["git repository prefix unread"],
    };
  }
  const diff = git(root, [
    "diff",
    "--no-renames",
    "--relative",
    "--no-ext-diff",
    "--no-textconv",
    "--diff-filter=MDT",
    "--raw",
    "--no-abbrev",
    "-z",
    revision,
    "--",
  ]);
  const paths = diff.ok ? readChangedPaths(diff.out) : undefined;
  if (!paths) {
    return {
      compared: true,
      revision,
      prefix,
      changedFiles: [],
      changes: [],
      incomplete: ["git diff HEAD failed"],
    };
  }
  const discovery = discoverInstructionFiles(root);
  const known = new Set(discovery.files);
  const changed = paths.filter(({ file }) => known.has(file) || isInstructionFile(file));
  const changes: RuleChange[] = [];
  const incomplete: string[] = [];
  for (const { file, mode, blob } of changed) {
    if (mode !== "100644" && mode !== "100755") {
      incomplete.push(`${file} (HEAD version not a regular file)`);
      continue;
    }
    const committed = git(root, ["cat-file", "blob", blob]);
    if (!committed.ok || committed.out.includes("\0")) {
      incomplete.push(`${file} (HEAD version unread)`);
      continue;
    }
    const current = workingInstruction(root, file);
    if (current === undefined) {
      incomplete.push(`${file} (working tree version unread)`);
      continue;
    }
    changes.push(...ruleChanges(file, committed.out, current));
  }
  return {
    compared: true,
    revision,
    prefix,
    changedFiles: changed.map(({ file }) => file),
    changes,
    incomplete,
  };
}
