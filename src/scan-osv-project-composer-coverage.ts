import { basename } from "node:path";
import { scannerRecord, type ScannerGap } from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import { isOsvComposerLockName } from "./osv-manifests.js";
import { isGitCommitHash, type OsvReport } from "./osv-report.js";
import {
  observeOsvProjectLocks,
  osvProjectLockLabel,
  readOsvProjectLock,
  sameOsvProjectRoot,
  type OsvProjectLockPlan,
} from "./scan-osv-project-lock-observation.js";
import { hasGoJsonKeyAlias, parseJsonObject } from "./utils/json-object.js";

type ReportedPackage = OsvReport["inventory"][number];
type Claim = { path: string; packages: ReportedPackage[] };

const MAX_COMPOSER_LOCK_BYTES = 8 * 1024 * 1024;
const PACKAGE_NAME = /^[a-z0-9]+(?:[_.-][a-z0-9]+)*\/[a-z0-9]+(?:[_.-][a-z0-9]+)*$/;
const LOCKED_VERSION = /^(?:v?\d[0-9a-z._+-]*|dev-[0-9a-z._/-]+)$/i;
const REMOTE_URL =
  /^(?:(?:https?|ftp|ssh|git(?:\+ssh)?|svn(?:\+ssh)?):\/\/[^/]|[^\s@:/]+@[^\s:/]+:)/i;
const malformed: ScannerGap = { status: "malformed", reason: "invalid Composer package inventory" };
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "a locked Composer package has no supported version or origin",
};

function composerLock(path: string): boolean {
  return isOsvComposerLockName(basename(path));
}

export function observeOsvComposerSources(
  root: string,
  files: readonly string[],
): OsvProjectLockPlan {
  return observeOsvProjectLocks(root, files.filter(composerLock));
}

function packageKey(name: string, version: string, commit?: string): string {
  return JSON.stringify([name, version, commit?.toLowerCase()]);
}

function isLocalUrl(url: unknown): boolean {
  return typeof url === "string" && url !== "" && (/^file:/i.test(url) || !REMOTE_URL.test(url));
}

function transportFields(
  value: unknown,
): { reference?: string; configured?: boolean } | ScannerGap {
  if (value === undefined || value === null) return {};
  if (!scannerRecord(value) || hasGoJsonKeyAlias(value, ["type", "url", "reference"]))
    return malformed;
  const { type, url, reference } = value;
  if (![type, url, reference].every((field) => field == null || typeof field === "string"))
    return malformed;
  if (type === "path" || isLocalUrl(url)) return unsupported;
  return {
    reference: typeof reference === "string" ? reference || undefined : undefined,
    configured: Boolean(type || url || reference),
  };
}

function refIdentity(ref: string, version: string): string | undefined {
  if (ref.includes(".") && ref.replace(/^v/i, "") === version.replace(/^v/i, "")) return version;
  return isGitCommitHash(ref) ? ref.toLowerCase() : undefined;
}

function lockedReference(
  dist: unknown,
  source: unknown,
  version: string,
): { commit?: string } | ScannerGap {
  const distribution = transportFields(dist);
  if ("status" in distribution) return distribution;
  const checkout = transportFields(source);
  if ("status" in checkout) return checkout;
  const distRef = distribution.reference;
  const identity = distRef ? refIdentity(distRef, version) : version;
  if (!identity) return unsupported;
  // OSV only reads the distribution reference. An alternative checkout must agree with it.
  if (
    checkout.configured &&
    (!checkout.reference || refIdentity(checkout.reference, version) !== identity)
  )
    return unsupported;
  return isGitCommitHash(distRef) ? { commit: identity } : {};
}

function lockedPackage(row: unknown): { name: string; key: string } | ScannerGap {
  if (!scannerRecord(row) || hasGoJsonKeyAlias(row, ["name", "version", "dist", "source"]))
    return malformed;
  const { name, version, dist, source } = row;
  if (typeof name !== "string" || typeof version !== "string") return malformed;
  if (
    name.length > 256 ||
    version.length > 256 ||
    !PACKAGE_NAME.test(name) ||
    !LOCKED_VERSION.test(version)
  )
    return unsupported;
  const reference = lockedReference(dist, source, version);
  if ("status" in reference) return reference;
  if (!reference.commit && /(?:^dev-|-dev$)/i.test(version)) return unsupported;
  return { name, key: packageKey(name, version, reference.commit) };
}

function composerInventory(bytes: Buffer): Set<string> | ScannerGap {
  const parsed = parseJsonObject(bytes, MAX_COMPOSER_LOCK_BYTES);
  if ("issues" in parsed) return malformed;
  const { packages, "packages-dev": devPackages } = parsed.value;
  if (
    hasGoJsonKeyAlias(parsed.value, ["packages", "packages-dev"]) ||
    !Array.isArray(packages) ||
    !Array.isArray(devPackages)
  )
    return malformed;
  const names = new Set<string>();
  const keys = new Set<string>();
  for (const rows of [packages, devPackages]) {
    for (const row of rows) {
      const identity = lockedPackage(row);
      if ("status" in identity) return identity;
      if (names.has(identity.name)) return malformed;
      names.add(identity.name);
      keys.add(identity.key);
    }
  }
  return keys;
}

function composerClaims(
  plan: OsvProjectLockPlan,
  report: OsvReport,
): Map<string, Claim> | ScannerGap {
  const claims = new Map<string, Claim>();
  for (const [source, packages] of report.inventoryBySource) {
    if (!composerLock(source.path)) continue;
    const file = osvProjectLockLabel(plan, source.path);
    if (!file) return { status: "partial", reason: "OSV reported an unobserved composer.lock" };
    if (source.type !== "lockfile" || claims.has(file))
      return {
        status: "partial",
        reason: `OSV reported ambiguous coverage for ${sanitizeDisplayText(file)}`,
      };
    claims.set(file, { path: source.path, packages });
  }
  return claims;
}

function reportedPackageKey(pkg: ReportedPackage): string | undefined {
  if (pkg.ecosystem !== "Packagist" || !pkg.version || (pkg.reportedRevision && !pkg.commit))
    return undefined;
  return packageKey(pkg.name, pkg.version, pkg.commit);
}

function compareComposerPackages(
  bytes: Buffer,
  packages: ReportedPackage[],
): ScannerGap | undefined {
  const inventory = composerInventory(bytes);
  if ("status" in inventory) return inventory;
  const reported = new Set(packages.map(reportedPackageKey));
  if (
    inventory.size !== packages.length ||
    reported.size !== packages.length ||
    [...inventory].some((key) => !reported.has(key))
  )
    return {
      status: "partial",
      reason: "OSV's package inventory does not match the Composer lockfile",
    };
  return undefined;
}

export function readOsvProjectComposerCoverage(
  plan: OsvProjectLockPlan | undefined,
  report: OsvReport,
): ScannerGap | undefined {
  if (!plan || report.gap || report.unidentifiedSource) return undefined;
  if (!sameOsvProjectRoot(plan))
    return { status: "partial", reason: "The Composer source directory changed during the scan" };
  const claims = composerClaims(plan, report);
  if ("status" in claims) return claims;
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
    const gap = compareComposerPackages(bytes, claim.packages);
    if (gap) return { ...gap, reason: `${label}: ${gap.reason}` };
  }
  return undefined;
}
