import { basename } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import { isOsvCargoLockName } from "./osv-manifests.js";
import type { OsvReport } from "./osv-report.js";
import { osvCargoIdentityKey, readOsvCargoLockInventory } from "./scan-osv-cargo-lock-inventory.js";
import {
  observeOsvProjectLocks,
  osvProjectLockLabel,
  readOsvProjectLock,
  sameOsvProjectRoot,
  type OsvProjectLockPlan,
} from "./scan-osv-project-lock-observation.js";

type ReportedPackage = OsvReport["inventory"][number];
type CargoClaim = { path: string; packages: ReportedPackage[] };

function isCargoLock(path: string): boolean {
  return isOsvCargoLockName(basename(path));
}

export function observeOsvCargoSources(root: string, files: readonly string[]): OsvProjectLockPlan {
  return observeOsvProjectLocks(root, files.filter(isCargoLock));
}

function plannedCargoClaims(
  plan: OsvProjectLockPlan,
  report: OsvReport,
): Map<string, CargoClaim> | ScannerGap {
  const claims = new Map<string, CargoClaim>();
  for (const [source, packages] of report.inventoryBySource) {
    if (!isCargoLock(source.path)) continue;
    const file = osvProjectLockLabel(plan, source.path);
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

export function readOsvProjectCargoCoverage(
  plan: OsvProjectLockPlan | undefined,
  report: OsvReport,
): ScannerGap | undefined {
  if (!plan || report.gap || report.unidentifiedSource) return undefined;
  if (!sameOsvProjectRoot(plan))
    return { status: "partial", reason: "The Cargo source directory changed during the scan" };
  const claims = plannedCargoClaims(plan, report);
  if ("status" in claims) return claims;
  const findingKeys = cargoFindingKeys(report);
  for (const file of plan.files.keys()) {
    const label = sanitizeDisplayText(file);
    const claim = claims.get(file);
    if (!claim) return { status: "partial", reason: `OSV did not identify ${label}` };
    const bytes = readOsvProjectLock(plan, file, claim.path);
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
