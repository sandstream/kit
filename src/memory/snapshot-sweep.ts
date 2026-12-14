/**
 * Remove memory snapshot directories that a killed kit process left behind.
 *
 * `withMemoryDbSnapshot` removes its directory in a `finally` block. A process that
 * is killed (SIGKILL, a forced restart, a crash) never runs that block, and each
 * left-over directory holds a full copy of the memory database. On one machine 42
 * such directories used 29 GB of a nearly full disk.
 *
 * Each snapshot directory records the pid of its owner. A directory is stale when
 * that process is gone, or when the directory is older than any real snapshot run.
 */
import { lstatSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const SNAPSHOT_PREFIX = "kit-memory-snapshot-";
const OWNER_FILE = "owner.pid";
// Directories from kit versions without an owner file. A snapshot run takes
// seconds to minutes, so a directory this old has no live owner.
const UNOWNED_MAX_AGE_MS = 6 * 60 * 60 * 1000;
// Guard against pid reuse: a live pid on a directory this old is another process.
const OWNED_MAX_AGE_MS = 24 * 60 * 60 * 1000;

export interface SweepDeps {
  root: string;
  now: () => number;
  alive: (pid: number) => boolean;
  uid: number | undefined;
  selfPid: number;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function defaultDeps(): SweepDeps {
  return {
    root: tmpdir(),
    now: () => Date.now(),
    alive: pidAlive,
    uid: typeof process.getuid === "function" ? process.getuid() : undefined,
    selfPid: process.pid,
  };
}

/** Record the current process as the owner of a new snapshot directory. */
export function writeSnapshotOwner(dir: string): void {
  writeFileSync(join(dir, OWNER_FILE), String(process.pid), { flag: "wx", mode: 0o600 });
}

function ownerPid(dir: string): number | undefined {
  try {
    const pid = Number.parseInt(readFileSync(join(dir, OWNER_FILE), "utf8").trim(), 10);
    return Number.isSafeInteger(pid) && pid > 0 ? pid : undefined;
  } catch {
    return undefined;
  }
}

function isStale(path: string, d: SweepDeps): boolean {
  const info = lstatSync(path);
  // lstat: a symlink with the prefix is not ours to follow or delete.
  if (!info.isDirectory()) return false;
  if (d.uid !== undefined && info.uid !== d.uid) return false;
  const age = d.now() - info.mtimeMs;
  const pid = ownerPid(path);
  if (pid === undefined) return age > UNOWNED_MAX_AGE_MS;
  if (pid === d.selfPid) return false;
  return !d.alive(pid) || age > OWNED_MAX_AGE_MS;
}

/**
 * Delete stale snapshot directories under the temp root. Returns the removed paths.
 * Never throws: a failed sweep must not stop a backup.
 */
export function sweepStaleSnapshots(overrides: Partial<SweepDeps> = {}): string[] {
  const d = { ...defaultDeps(), ...overrides };
  const removed: string[] = [];
  let names: string[];
  try {
    names = readdirSync(d.root);
  } catch {
    return removed;
  }
  for (const name of names) {
    if (!name.startsWith(SNAPSHOT_PREFIX)) continue;
    const path = join(d.root, name);
    try {
      if (!isStale(path, d)) continue;
      rmSync(path, { recursive: true, force: true });
      removed.push(path);
    } catch {
      // Another process removed it first, or it is not ours: leave it.
    }
  }
  return removed;
}
