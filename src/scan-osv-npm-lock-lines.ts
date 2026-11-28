import { posix } from "node:path";
import { scannerRecord } from "./check-scanner-evidence.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import { npmAuditVersion } from "./npm-audit-identity.js";
import { grypeLegacyNpmLockLines } from "./scan-grype-npm-lines.js";
import { hasGoJsonKeyAlias, parseJsonObject } from "./utils/json-object.js";

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
const LOCK_FILE_FIELDS = ["lockfileVersion", "dependencies", "packages"];
const PACKAGE_FIELDS = ["link", "name", "resolved", "version"];
const REGISTRY_ARCHIVE = /^https?:\/\/[^\\\s?#]+\.tgz$/u;

function reportedPackageName(slot: string, name: unknown): string {
  if (typeof name === "string" && name.length > 0) return name;
  const base = posix.basename(slot);
  const scope = posix.basename(posix.normalize(posix.dirname(slot)));
  return scope.startsWith("@") ? scope + "/" + base : base;
}

function locatablePackage(row: Record<string, unknown>): boolean {
  const { link, name, resolved } = row;
  return (
    (link === undefined || link === false) &&
    (name === undefined || typeof name === "string") &&
    (resolved === undefined || (typeof resolved === "string" && REGISTRY_ARCHIVE.test(resolved)))
  );
}

function modernPackageSlots(packages: Record<string, unknown>) {
  const slots = new Map<string, string | undefined>();
  for (const [slot, row] of Object.entries(packages)) {
    if (!scannerRecord(row)) return undefined;
    if (!slot) continue;
    if (hasGoJsonKeyAlias(row, PACKAGE_FIELDS)) return undefined;
    const version = row.version;
    if (typeof version !== "string" || npmAuditVersion(version) === undefined) continue;
    const name = reportedPackageName(slot, row.name);
    if (!packageName(name)) continue;
    const key = JSON.stringify([name, version]);
    // Every exact tuple contributes to ambiguity, including unsupported sources and links.
    const unique = !slots.has(key) && relativePath(slot) && locatablePackage(row);
    slots.set(key, unique ? slot : undefined);
  }
  return slots;
}

function modernLockLines(packages: Record<string, unknown>, bytes: Buffer) {
  const slots = modernPackageSlots(packages);
  if (!slots) return undefined;
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const positions = locateJsonPropertyLines(text, ["packages"])?.get("packages");
  if (!positions) return undefined;

  const lines = new Map<string, number>();
  for (const [key, slot] of slots) {
    if (slot === undefined) continue;
    const line = positions.get(slot);
    if (line !== undefined) lines.set(key, line);
  }
  return lines;
}

/** Collect only unambiguous package coordinates from an OSV npm lockfile. */
export function osvNpmLockLines(bytes: Buffer): ReadonlyMap<string, number> | undefined {
  const parsed = parseJsonObject(bytes, MAX_LOCK_BYTES);
  if ("issues" in parsed) return undefined;
  const lock = parsed.value;
  if (hasGoJsonKeyAlias(lock, LOCK_FILE_FIELDS)) return undefined;
  if (lock.lockfileVersion === 1) {
    return Object.hasOwn(lock, "packages") ? undefined : grypeLegacyNpmLockLines(bytes);
  }
  if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) return undefined;
  return scannerRecord(lock.packages) ? modernLockLines(lock.packages, bytes) : undefined;
}
