import { createHash } from "node:crypto";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { basename, isAbsolute, join, resolve, sep } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import { isOsvCargoLockName } from "./osv-manifests.js";
import type { OsvReport } from "./osv-report.js";
import { readRegularFileDigest, sameFileObservation } from "./regular-file-digest.js";
import { validatedGitFindingFile } from "./reported-source-evidence.js";
import { osvCargoIdentityKey, readOsvCargoLockInventory } from "./scan-osv-cargo-lock-inventory.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32n * 1024n * 1024n;

type CargoLock = { path: string; stat: BigIntStats; sha256: string };
type CargoPlan = {
  root: string;
  physicalRoot: string | undefined;
  locks: ReadonlyMap<string, CargoLock | undefined>;
};
type ReportedPackage = OsvReport["inventory"][number];
type CargoClaim = { path: string; packages: ReportedPackage[] };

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

function isCargoLock(path: string): boolean {
  return isOsvCargoLockName(basename(path));
}

function observeCargoLock(path: string, budget: { remaining: bigint }): CargoLock | undefined {
  try {
    const stat = lstatSync(path, { bigint: true });
    if (!stat.isFile() || physicalPath(path) !== path || stat.size > BigInt(MAX_FILE_BYTES))
      return undefined;
    const charge = stat.size + 1n;
    if (charge > budget.remaining) return undefined;
    budget.remaining -= charge;
    const { sha256 } = readRegularFileDigest(path, stat, MAX_FILE_BYTES);
    if (physicalPath(path) === path) return { path, stat, sha256 };
  } catch {
    // A missing, changed or unreadable source cannot establish package coverage.
  }
  return undefined;
}

export function observeOsvCargoSources(root: string, files: readonly string[]): CargoPlan {
  const cargoFiles = files.filter(isCargoLock);
  const physicalRoot = cargoFiles.length > 0 ? physicalPath(root) : undefined;
  const locks = new Map<string, CargoLock | undefined>();
  const budget = { remaining: MAX_TOTAL_BYTES };
  for (const file of cargoFiles) {
    const label = validatedGitFindingFile(file.split(sep).join("/"));
    const lock =
      physicalRoot && label ? observeCargoLock(join(physicalRoot, file), budget) : undefined;
    locks.set(file, lock);
  }
  return { root: resolve(root), physicalRoot, locks };
}

function readStableCargoLock(lock: CargoLock): Buffer | undefined {
  try {
    if (physicalPath(lock.path) !== lock.path) return undefined;
    const bytes = readRegularFileBytesIfPresent(lock.path, MAX_FILE_BYTES, lock.stat);
    if (!bytes || physicalPath(lock.path) !== lock.path) return undefined;
    const current = lstatSync(lock.path, { bigint: true });
    if (!sameFileObservation(lock.stat, current)) return undefined;
    return createHash("sha256").update(bytes).digest("hex") === lock.sha256 ? bytes : undefined;
  } catch {
    return undefined;
  }
}

function cargoPaths(plan: CargoPlan): ReadonlyMap<string, string> {
  const paths = new Map<string, string>();
  const ambiguous = new Set<string>();
  const roots = new Set([plan.root, plan.physicalRoot]);
  for (const file of plan.locks.keys()) {
    for (const root of roots) {
      if (!root) continue;
      const path = pathKey(resolve(root, file));
      const previous = paths.get(path);
      if (previous && previous !== file) ambiguous.add(path);
      paths.set(path, file);
    }
  }
  for (const path of ambiguous) paths.delete(path);
  return paths;
}

function plannedCargoClaims(
  plan: CargoPlan,
  report: OsvReport,
): Map<string, CargoClaim> | ScannerGap {
  const paths = cargoPaths(plan);
  const claims = new Map<string, CargoClaim>();
  for (const [source, packages] of report.inventoryBySource) {
    if (!isCargoLock(source.path)) continue;
    const file = paths.get(pathKey(resolve(plan.root, source.path)));
    if (!file) return { status: "partial", reason: "OSV reported an unobserved Cargo.lock" };
    if (source.type !== "lockfile" || claims.has(file))
      return {
        status: "partial",
        reason: `OSV reported ambiguous coverage for ${sanitizeDisplayText(file)}`,
      };
    claims.set(file, { path: source.path, packages });
  }
  return claims;
}

function cargoPackageKey(pkg: ReportedPackage): string | undefined {
  if (pkg.ecosystem === "crates.io" && !pkg.reportedRevision && pkg.version)
    return osvCargoIdentityKey(pkg.name, pkg.version);
  return undefined;
}

function cargoFindingKeys(report: OsvReport): ReadonlyMap<string, Set<string>> {
  const findings = new Map<string, Set<string>>();
  for (const { source, package: pkg } of report.packages) {
    if (source?.type !== "lockfile" || !isCargoLock(source.path) || !pkg) continue;
    const key = cargoPackageKey(pkg);
    if (!key) continue;
    const keys = findings.get(source.path) ?? new Set<string>();
    keys.add(key);
    findings.set(source.path, keys);
  }
  return findings;
}

function verifyCargoClaim(
  inventory: ReturnType<typeof readOsvCargoLockInventory>,
  packages: CargoClaim["packages"],
  findingKeys: ReadonlySet<string> | undefined,
): ScannerGap | undefined {
  if ("status" in inventory) return inventory;
  const keys = new Set<string>();
  let unidentified = false;
  for (const pkg of packages) {
    const key = cargoPackageKey(pkg);
    if (key) keys.add(key);
    else unidentified = true;
  }
  if ([...inventory.registryKeys].some((key) => !keys.has(key)))
    return { status: "partial", reason: "OSV omitted package versions from the Cargo lockfile" };
  if (inventory.hasUnsupportedSources)
    return { status: "unsupported", reason: "OSV cannot verify all Cargo package origins" };
  const unknown = [...keys].some(
    (key) => !inventory.registryKeys.has(key) && !inventory.localKeys.has(key),
  );
  if (unidentified || unknown)
    return { status: "partial", reason: "OSV reported unverified Cargo package identities" };
  if (findingKeys && [...findingKeys].some((key) => inventory.localKeys.has(key)))
    return {
      status: "partial",
      reason: "OSV attributed a crates.io advisory to a local Cargo package",
    };
  return undefined;
}

function matchesCargoClaim(plan: CargoPlan, claim: CargoClaim, lock: CargoLock): boolean {
  // Use the reported traversal before normalization so a symlink before `..` cannot change roots.
  const path = isAbsolute(claim.path) ? claim.path : plan.root + sep + claim.path;
  return physicalPath(path) === lock.path;
}

export function readOsvProjectCargoCoverage(
  plan: CargoPlan | undefined,
  report: OsvReport,
): ScannerGap | undefined {
  if (!plan || report.gap || report.unidentifiedSource) return undefined;
  if (plan.locks.size > 0 && physicalPath(plan.root) !== plan.physicalRoot)
    return { status: "partial", reason: "The Cargo source directory changed during the scan" };
  const claims = plannedCargoClaims(plan, report);
  if ("status" in claims) return claims;
  const findingKeys = cargoFindingKeys(report);
  for (const [file, lock] of plan.locks) {
    const label = sanitizeDisplayText(file);
    const claim = claims.get(file);
    if (!claim) return { status: "partial", reason: `OSV did not identify ${label}` };
    const bytes =
      lock && matchesCargoClaim(plan, claim, lock) ? readStableCargoLock(lock) : undefined;
    if (!bytes)
      return {
        status: "partial",
        reason: `${label} could not be verified or changed during the scan`,
      };
    const gap = verifyCargoClaim(
      readOsvCargoLockInventory(bytes),
      claim.packages,
      findingKeys.get(claim.path),
    );
    if (gap) return { ...gap, reason: `${label}: ${gap.reason}` };
  }
  return undefined;
}
