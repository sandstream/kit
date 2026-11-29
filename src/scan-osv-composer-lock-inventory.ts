import { scannerRecord, type ScannerGap } from "./check-scanner-evidence.js";
import { isGitCommitHash } from "./osv-report.js";
import type {
  OsvVersionedLockInventory,
  OsvVersionedLockPackage,
} from "./scan-osv-project-lock-observation.js";
import { hasGoJsonKeyAlias, parseJsonObject } from "./utils/json-object.js";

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

function lockedPackage(row: unknown): OsvVersionedLockPackage | ScannerGap {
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
  return { name, version, ...reference };
}

export function readOsvComposerLockInventory(bytes: Buffer): OsvVersionedLockInventory {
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
  const result: OsvVersionedLockPackage[] = [];
  for (const rows of [packages, devPackages]) {
    for (const row of rows) {
      const identity = lockedPackage(row);
      if ("status" in identity) return identity;
      if (names.has(identity.name)) return malformed;
      names.add(identity.name);
      result.push(identity);
    }
  }
  return result;
}
