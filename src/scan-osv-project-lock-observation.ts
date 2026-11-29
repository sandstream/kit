import { createHash } from "node:crypto";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { readRegularFileDigest, sameFileObservation } from "./regular-file-digest.js";
import { validatedGitFindingFile } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32n * 1024n * 1024n;

type ObservedLock = { path: string; stat: BigIntStats; sha256: string };
export type OsvProjectLockPlan = {
  root: string;
  physicalRoot: string | undefined;
  files: ReadonlyMap<string, ObservedLock | undefined>;
  absent: ReadonlySet<string>;
  reportPaths: ReadonlyMap<string, string>;
};

export type OsvVersionedLockPackage = { name: string; version: string; commit?: string };
export type OsvVersionedLockInventory = readonly OsvVersionedLockPackage[] | ScannerGap;

function physicalPath(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

function pathKey(path: string): string {
  return process.platform === "win32" ? path.toLowerCase() : path;
}

function lockStat(path: string): BigIntStats | "absent" | undefined {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? "absent" : undefined;
  }
}

function observeLock(
  path: string,
  budget: { remaining: bigint },
): ObservedLock | "absent" | undefined {
  const stat = lockStat(path);
  if (!stat || stat === "absent") return stat;
  if (!stat.isFile() || physicalPath(path) !== path || stat.size > BigInt(MAX_FILE_BYTES))
    return undefined;
  try {
    const charge = stat.size + 1n;
    if (charge > budget.remaining) return undefined;
    budget.remaining -= charge;
    const { sha256 } = readRegularFileDigest(path, stat, MAX_FILE_BYTES);
    if (physicalPath(path) === path) return { path, stat, sha256 };
  } catch {
    // Unreadable or unstable inputs cannot establish package coverage.
  }
  return undefined;
}

function reportPaths(root: string, physicalRoot: string | undefined, files: Iterable<string>) {
  const paths = new Map<string, string>();
  const ambiguous = new Set<string>();
  const roots = new Set([root, physicalRoot]);
  for (const file of files) {
    for (const base of roots) {
      if (!base) continue;
      const path = pathKey(resolve(base, file));
      const previous = paths.get(path);
      if (previous && previous !== file) ambiguous.add(path);
      paths.set(path, file);
    }
  }
  for (const path of ambiguous) paths.delete(path);
  return paths;
}

export function observeOsvProjectLocks(
  root: string,
  labels: readonly string[],
): OsvProjectLockPlan {
  const absoluteRoot = resolve(root);
  const physicalRoot = labels.length > 0 ? physicalPath(absoluteRoot) : undefined;
  const files = new Map<string, ObservedLock | undefined>();
  const absent = new Set<string>();
  const budget = { remaining: MAX_TOTAL_BYTES };
  for (const file of new Set(labels)) {
    const label = validatedGitFindingFile(file.split(sep).join("/"));
    const lock = physicalRoot && label ? observeLock(join(physicalRoot, file), budget) : undefined;
    if (lock === "absent") absent.add(file);
    files.set(file, lock === "absent" ? undefined : lock);
  }
  return {
    root: absoluteRoot,
    physicalRoot,
    files,
    absent,
    reportPaths: reportPaths(absoluteRoot, physicalRoot, files.keys()),
  };
}

export function sameOsvProjectRoot(plan: OsvProjectLockPlan): boolean {
  return plan.files.size === 0 || physicalPath(plan.root) === plan.physicalRoot;
}

export function osvProjectLockLabel(
  plan: OsvProjectLockPlan,
  reportedPath: string,
): string | undefined {
  return plan.reportPaths.get(pathKey(resolve(plan.root, reportedPath)));
}

export function remainsMissingOsvProjectLock(plan: OsvProjectLockPlan, label: string): boolean {
  return (
    !!plan.physicalRoot &&
    plan.absent.has(label) &&
    lockStat(join(plan.physicalRoot, label)) === "absent"
  );
}

export function matchesOsvProjectLock(
  plan: OsvProjectLockPlan,
  label: string,
  reportedPath: string,
): boolean {
  const lock = plan.files.get(label);
  if (!lock) return false;
  // Preserve the reported traversal so a symlink before a parent segment cannot change roots.
  const path = isAbsolute(reportedPath) ? reportedPath : plan.root + sep + reportedPath;
  return physicalPath(path) === lock.path;
}

export function readOsvProjectLock(
  plan: OsvProjectLockPlan,
  label: string,
  reportedPath?: string,
): Buffer | undefined {
  const lock = plan.files.get(label);
  if (!lock) return undefined;
  if (reportedPath !== undefined && !matchesOsvProjectLock(plan, label, reportedPath))
    return undefined;
  if (physicalPath(lock.path) !== lock.path) return undefined;
  try {
    const bytes = readRegularFileBytesIfPresent(lock.path, MAX_FILE_BYTES, lock.stat);
    if (!bytes || physicalPath(lock.path) !== lock.path) return undefined;
    const current = lstatSync(lock.path, { bigint: true });
    if (!sameFileObservation(lock.stat, current)) return undefined;
    return createHash("sha256").update(bytes).digest("hex") === lock.sha256 ? bytes : undefined;
  } catch {
    return undefined;
  }
}
