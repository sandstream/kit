/**
 * kit memory — current-project resolution.
 *
 * Memory search defaults to the current project (relevance + blast-radius
 * containment); the repo root is the project boundary. Falls back to cwd when not
 * inside a git repo. Pure read — no model calls, no writes.
 */
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, posix, resolve, win32 } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { parse } from "smol-toml";
import { identityOf, sameIdentity } from "../utils/same-file.js";

const PROJECT_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

export interface ProjectIdentityInitialization {
  id: string;
  root: string;
  path: string;
  created: boolean;
}

function projectRoot(path: string): string {
  const local = resolveLocalProjectPath(path);
  return resolveLocalProjectPath(getCurrentProjectRoot(local));
}

/** Explicit checked-in identity. Association only: it is public, not authentication. */
export function getProjectIdentity(path: string): { id: string; root: string } | null {
  const root = projectRoot(path);
  try {
    const config = parse(readFileSync(resolve(root, ".kit.toml"), "utf8")) as Record<
      string,
      unknown
    >;
    const memory = config.memory as Record<string, unknown> | undefined;
    const id = typeof memory?.project_id === "string" ? memory.project_id.trim() : "";
    if (!PROJECT_ID.test(id)) return null;
    return { id: id.toLowerCase(), root };
  } catch {
    return null;
  }
}

function configWithProjectIdentity(source: string, id: string): string {
  const newline = source.includes("\r\n") ? "\r\n" : "\n";
  const assignment = `project_id = "${id}"`;
  const memoryHeader = /^\s*\[memory\]\s*(?:#.*)?$/m;
  const nestedMemoryHeader = /^\s*\[memory\.[^\]]+\]\s*(?:#.*)?$/m;

  if (memoryHeader.test(source)) {
    return source.replace(memoryHeader, (header) => `${header}${newline}${assignment}`);
  }
  const nested = nestedMemoryHeader.exec(source);
  if (nested?.index !== undefined) {
    return `${source.slice(0, nested.index)}[memory]${newline}${assignment}${newline}${newline}${source.slice(nested.index)}`;
  }
  const separator =
    source.length === 0 ? "" : source.endsWith(newline) ? newline : `${newline}${newline}`;
  return `${source}${separator}[memory]${newline}${assignment}${newline}`;
}

/** Create the checked-in cross-clone association once; never rotate an existing identity. */
export function initializeProjectIdentity(path: string): ProjectIdentityInitialization {
  const root = projectRoot(path);
  const configPath = resolve(root, ".kit.toml");
  if (existsSync(configPath) && lstatSync(configPath).isSymbolicLink()) {
    throw new Error(`Refusing to update symlinked project config: ${configPath}`);
  }

  const source = existsSync(configPath) ? readFileSync(configPath, "utf8") : "version = 1\n";
  let parsed: Record<string, unknown>;
  try {
    parsed = parse(source) as Record<string, unknown>;
  } catch (err) {
    throw new Error(
      `Cannot initialize project identity because ${configPath} is invalid TOML: ${(err as Error).message}`,
      { cause: err },
    );
  }
  const memory = parsed.memory as Record<string, unknown> | undefined;
  if (memory?.project_id !== undefined) {
    const existing = typeof memory.project_id === "string" ? memory.project_id.trim() : "";
    if (!PROJECT_ID.test(existing)) {
      throw new Error(`Invalid existing [memory].project_id in ${configPath}; expected a UUID.`);
    }
    return { id: existing.toLowerCase(), root, path: configPath, created: false };
  }

  const id = randomUUID();
  const content = configWithProjectIdentity(source, id);
  // Validate both syntax and semantics before publication. A table-looking line
  // inside a TOML multiline string must not become the insertion point and make
  // the command report a durable identity that cannot be read back.
  const next = parse(content) as Record<string, unknown>;
  const nextMemory = next.memory as Record<string, unknown> | undefined;
  if (nextMemory?.project_id !== id) {
    throw new Error(
      `Cannot initialize project identity in ${configPath}: generated [memory].project_id was not readable after insertion.`,
    );
  }
  const mode = existsSync(configPath) ? lstatSync(configPath).mode & 0o777 : 0o600;
  const temporary = `${configPath}.kit-tmp-${process.pid}-${randomUUID()}`;
  let fd: number | undefined;
  try {
    fd = openSync(temporary, "wx", mode);
    writeFileSync(fd, content, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    chmodSync(temporary, mode);
    renameSync(temporary, configPath);
  } catch (err) {
    if (fd !== undefined) closeSync(fd);
    rmSync(temporary, { force: true });
    throw err;
  }
  return { id, root, path: configPath, created: true };
}

export function prepareProjectIdentities(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS memory_projects (
    project_id TEXT NOT NULL,
    project_path TEXT NOT NULL,
    observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (project_id, project_path)
  )`);
}

export function registerProjectIdentity(db: DatabaseSync, path: string | null | undefined): void {
  if (!path) return;
  const identity = getProjectIdentity(path);
  if (!identity) return;
  prepareProjectIdentities(db);
  const remember = db.prepare(
    `INSERT INTO memory_projects (project_id, project_path, observed_at)
     VALUES (?, ?, CURRENT_TIMESTAMP)
     ON CONFLICT(project_id, project_path) DO UPDATE SET observed_at=excluded.observed_at`,
  );
  const observedRoot = resolve(getCurrentProjectRoot(resolve(path)));
  for (const root of new Set([observedRoot, identity.root])) remember.run(identity.id, root);
}

export function mergeProjectIdentities(target: DatabaseSync, source: DatabaseSync): void {
  const exists = source
    .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_projects'")
    .get();
  if (!exists) return;
  prepareProjectIdentities(target);
  const insert = target.prepare(
    "INSERT OR IGNORE INTO memory_projects (project_id, project_path, observed_at) VALUES (?, ?, ?)",
  );
  for (const row of source.prepare("SELECT * FROM memory_projects").iterate()) {
    const id = typeof row.project_id === "string" ? row.project_id.toLowerCase() : "";
    const path = typeof row.project_path === "string" ? row.project_path : "";
    if (!PROJECT_ID.test(id) || (!posix.isAbsolute(path) && !win32.isAbsolute(path))) continue;
    insert.run(id, path, typeof row.observed_at === "string" ? row.observed_at : null);
  }
}

/** Canonicalize existing ancestors as well, so a not-yet-cloned destination is stable. */
export function resolveLocalProjectPath(path: string): string {
  let ancestor = resolve(path);
  const suffix: string[] = [];
  for (;;) {
    try {
      return resolve(realpathSync(ancestor), ...suffix);
    } catch {
      const parent = dirname(ancestor);
      if (parent === ancestor) return resolve(path);
      suffix.unshift(basename(ancestor));
      ancestor = parent;
    }
  }
}

export function getCurrentProjectRoot(cwd: string = process.cwd()): string {
  try {
    const root = execFileSync("git", ["rev-parse", "--show-toplevel"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (root) return root;
  } catch {
    // not a git repo (or git unavailable) — fall back to cwd
  }
  return cwd;
}

/** Git and Node use different separators for the same Windows path. Keep raw paths in storage. */
export function recallRootVariants(root: string): string[] {
  if (!/^(?:[A-Za-z]:[\\/]|\\\\|\/\/)/.test(root)) return [root];
  return [...new Set([root, root.replaceAll("\\", "/"), root.replaceAll("/", "\\")])];
}

/**
 * Stored spellings of the same directories, for Windows recall.
 *
 * Rows keep the cwd spelling they were recorded with. On Windows, 8.3 short names (RUNNER~1)
 * survive Node's realpath while git reports long names, so a short-spelled row never matched
 * a long-spelled root. A stored path counts only when it resolves,
 * natively, to a recall root or a path below it, so recall cannot widen to other folders.
 */
// A named type: lizard misreads an inline function-typed parameter and merges functions.
type NativeResolver = (path: string) => string | null;

export function storedAliases(roots: string[], stored: string[], native: NativeResolver): string[] {
  const key = (path: string) => {
    let normalized = path.replaceAll("\\", "/").toLowerCase();
    while (normalized.endsWith("/")) normalized = normalized.slice(0, -1);
    return normalized;
  };
  const targets = roots.flatMap((root) => {
    const resolved = native(root);
    return resolved ? [key(resolved)] : [];
  });
  return stored.filter((path) => {
    const resolved = native(path);
    if (!resolved) return false;
    const candidate = key(resolved);
    return targets.some((target) => candidate === target || candidate.startsWith(target + "/"));
  });
}

function nativePath(path: string): string | null {
  try {
    return realpathSync.native(path);
  } catch {
    return null;
  }
}

/** Distinct absolute Windows paths the store has recorded as a scope, across recall tables. */
function storedWindowsScopes(db: DatabaseSync): string[] {
  // Case and separator variants are already matched by the recall SQL; only 8.3 names
  // (always containing `~`) need resolving, which keeps this to a filtered scan per recall.
  const queries = [
    "SELECT DISTINCT COALESCE(recall_cwd, cwd) AS p FROM messages WHERE instr(COALESCE(recall_cwd, cwd), '~') > 0",
    "SELECT DISTINCT COALESCE(recall_scope, scope) AS p FROM pending_actions WHERE instr(COALESCE(recall_scope, scope), '~') > 0",
    "SELECT DISTINCT COALESCE(recall_project_path, project_path) AS p FROM saved_threads WHERE instr(COALESCE(recall_project_path, project_path), '~') > 0",
  ];
  const paths = new Set<string>();
  for (const sql of queries) {
    try {
      for (const row of db.prepare(sql).all()) {
        const p = row.p;
        if (typeof p === "string" && /^[A-Za-z]:[\\/]/.test(p)) paths.add(p);
      }
    } catch {
      // Older stores lack some recall columns or tables; the others still apply.
    }
  }
  return [...paths];
}

function sameLocalDirectory(left: string, right: string): boolean {
  if (left === right) return true;
  try {
    const normalized = (path: string) =>
      process.platform === "win32"
        ? resolveLocalProjectPath(path).replaceAll("\\", "/").toLowerCase()
        : resolveLocalProjectPath(path);
    if (normalized(left) === normalized(right)) return true;
    const a = identityOf(left);
    const b = identityOf(right);
    return !!a?.isDirectory() && !!b?.isDirectory() && sameIdentity(a, b);
  } catch {
    return false;
  }
}

function distinctRecallRoots(roots: string[]): string[] {
  return [...new Set(roots.flatMap(recallRootVariants))];
}

/** Expand recall only to Git-registered worktrees, never unrelated clones with the same name. */
export function getProjectRecallRoots(projectPath: string, db?: DatabaseSync): string[] {
  const roots = registeredRecallRoots(projectPath, db);
  if (process.platform !== "win32" || !db) return roots;
  return distinctRecallRoots([
    ...roots,
    ...storedAliases(roots, storedWindowsScopes(db), nativePath),
  ]);
}

/** Worktree paths from `git worktree list --porcelain -z`, minus those git marks `prunable`
 *  (the directory is gone): a deleted worktree must not keep widening the recall scope. */
function livingWorktrees(porcelain: string): string[] {
  const roots: string[] = [];
  let current: string | null = null;
  let isPrunable = false;
  const flush = () => {
    if (current !== null && !isPrunable) roots.push(current);
  };
  for (const field of porcelain.split("\0")) {
    if (field.startsWith("worktree ")) {
      flush();
      current = field.slice("worktree ".length);
      isPrunable = false;
    } else if (field === "prunable" || field.startsWith("prunable ")) {
      isPrunable = true;
    }
  }
  flush();
  return roots;
}

function registeredPathKey(path: string): string {
  const windows = /^(?:[A-Za-z]:[\\/]|\\\\|\/\/)/.test(path);
  const normalized = windows
    ? win32.normalize(path).replaceAll("\\", "/").toLowerCase()
    : posix.normalize(path);
  return normalized.replace(/\/+$/, "") || "/";
}

/** Historical registrations can agree on a clone or disagree about a reused path. */
function unambiguousRegisteredRoots(db: DatabaseSync, id: string): string[] {
  const roots = db.prepare("SELECT project_id, project_path FROM memory_projects").iterate();
  const byPath = new Map<string, string | null>();
  const candidates: { path: string; key: string }[] = [];
  for (const { project_id: projectId, project_path: path } of roots) {
    if (typeof projectId !== "string" || typeof path !== "string") continue;
    const registeredId = projectId.toLowerCase();
    const key = registeredPathKey(path);
    const prior = byPath.get(key);
    byPath.set(key, prior === undefined || prior === registeredId ? registeredId : null);
    if (registeredId === id) candidates.push({ path, key });
  }
  return candidates.filter(({ key }) => byPath.get(key) === id).map(({ path }) => path);
}

function registeredRecallRoots(projectPath: string, db?: DatabaseSync): string[] {
  // A path imported from another OS is evidence, not a local alias. Resolving /srv on Windows
  // would silently turn it into the current drive's \srv and widen the recall scope.
  if (process.platform === "win32" && /^\/(?!\/)/.test(projectPath)) return [projectPath];
  if (process.platform !== "win32" && /^(?:[A-Za-z]:[\\/]|\\\\|\/\/)/.test(projectPath))
    return recallRootVariants(projectPath);
  const canonical = resolveLocalProjectPath(projectPath);
  const localRoots = [...new Set([projectPath, canonical])];
  const identity = getProjectIdentity(canonical);
  if (identity && db) {
    try {
      const registered = unambiguousRegisteredRoots(db, identity.id);
      localRoots.push(identity.root, ...registered);
    } catch {
      // Older read-only stores have no identity registry; retain path-only recall.
    }
  }
  try {
    // An explicitly scoped subdirectory must not silently expand to the whole repository.
    if (!sameLocalDirectory(getCurrentProjectRoot(canonical), canonical))
      return distinctRecallRoots(localRoots);
    const records = execFileSync("git", ["worktree", "list", "--porcelain", "-z"], {
      cwd: canonical,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 2000,
    });
    const roots = livingWorktrees(records);
    return distinctRecallRoots([
      ...localRoots,
      ...roots.flatMap((root) => [root, resolveLocalProjectPath(root)]),
    ]);
  } catch {
    return distinctRecallRoots(localRoots);
  }
}
