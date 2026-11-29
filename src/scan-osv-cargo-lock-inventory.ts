import { isUtf8 } from "node:buffer";
import { parse } from "smol-toml";

import { scannerRecord } from "./check-scanner-evidence.js";

type CargoInventory = {
  registryKeys: ReadonlySet<string>;
  localKeys: ReadonlySet<string>;
  hasUnsupportedSources: boolean;
};

type CargoGap = { status: "malformed" | "unsupported" | "partial"; reason: string };
type CargoSource = "registry" | "local" | "unsupported";
type CargoEntry = {
  name: string;
  key: string;
  source?: string;
  kind: CargoSource;
  dependencies: string[];
};

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
const MAX_PACKAGES = 20_000;
const MAX_DEPENDENCIES_PER_PACKAGE = 4096;
const MAX_LOCAL_NAME = 128;
const MAX_VERSION = 128;
const MAX_SOURCE = 4096;
const CRATES_IO = new Set([
  "registry+https://github.com/rust-lang/crates.io-index",
  "sparse+https://index.crates.io/",
]);
const HEADER_FIELDS = new Set(["version", "package", "metadata", "patch"]);
const LEGACY_HEADER_FIELDS = new Set(["package", "root", "metadata", "patch"]);
const PACKAGE_FIELDS = new Set(["name", "version", "source", "checksum", "dependencies"]);
const CARGO_NAME = /^[\p{L}\p{N}_-]+$/u;
const CRATES_IO_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const VERSION =
  /^(0|[1-9]\d{0,19})\.(0|[1-9]\d{0,19})\.(0|[1-9]\d{0,19})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const MAX_CARGO_NUMBER = "18446744073709551615";
const CHECKSUM = /^[0-9a-f]{64}$/i;
const SOURCE = /^[a-z][a-z0-9-]{0,15}\+([a-z][a-z0-9+.-]{0,15}:\/\/.+)$/i;
const DEPENDENCY = /^([^ ]+)(?: ([^ ]+)(?: \(([^ ]+)\))?)?$/;

const malformed: CargoGap = {
  status: "malformed",
  reason: "Cargo lockfile has an invalid package inventory",
};
const unsupportedVersion: CargoGap = {
  status: "unsupported",
  reason: "Cargo lockfile format version or legacy layout is unsupported",
};
const unsupportedLayout: CargoGap = {
  status: "unsupported",
  reason: "Cargo lockfile contains sections outside the supported package inventory",
};
const unsupportedReplacement: CargoGap = {
  status: "unsupported",
  reason: "Cargo lockfile contains a package replacement Kit cannot verify",
};
const ambiguousSource: CargoGap = {
  status: "partial",
  reason: "Cargo lockfile uses the same package identity for different sources",
};
const unresolvedDependency: CargoGap = {
  status: "partial",
  reason: "Cargo lockfile has an unresolved or ambiguous declared dependency",
};

function cargoName(name: string): boolean {
  return name.length <= MAX_LOCAL_NAME && CARGO_NAME.test(name);
}

function cargoVersion(version: string): boolean {
  if (version.length > MAX_VERSION) return false;
  const match = VERSION.exec(version);
  if (!match || match[0] !== version) return false;
  const [, major, minor, patch, pre] = match;
  if ([major, minor, patch].some((part) => part.length === 20 && part > MAX_CARGO_NUMBER))
    return false;
  return !pre?.split(".").some((part) => /^0\d+$/.test(part));
}

/** The report must distinguish case and the exact Cargo version, including build metadata. */
export function osvCargoIdentityKey(name: string, version: string): string | undefined {
  return cargoName(name) && cargoVersion(version) ? JSON.stringify([name, version]) : undefined;
}

function cargoSource(source: unknown): CargoSource | undefined {
  if (source === undefined) return "local";
  if (typeof source !== "string" || source.length > MAX_SOURCE || /[\s\\\p{Cc}]/u.test(source))
    return undefined;
  if (CRATES_IO.has(source)) return "registry";
  const match = SOURCE.exec(source);
  if (!match || /%(?![0-9a-f]{2})/i.test(source)) return undefined;
  try {
    const url = new URL(match[1]);
    return url.hostname || url.protocol === "file:" ? "unsupported" : undefined;
  } catch {
    return undefined;
  }
}

function cargoDependencies(value: unknown): string[] | undefined {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_DEPENDENCIES_PER_PACKAGE) return undefined;
  const maxLength = MAX_LOCAL_NAME + MAX_VERSION + MAX_SOURCE + 4;
  return value.every((dep) => typeof dep === "string" && dep.length <= maxLength)
    ? value
    : undefined;
}

function readEntry(value: unknown): CargoEntry | undefined {
  if (!scannerRecord(value) || Object.keys(value).some((key) => !PACKAGE_FIELDS.has(key)))
    return undefined;
  const { name, version, source, checksum } = value;
  if (typeof name !== "string" || typeof version !== "string") return undefined;
  const key = osvCargoIdentityKey(name, version);
  const kind = cargoSource(source);
  const dependencies = cargoDependencies(value.dependencies);
  if (!key || !kind || !dependencies) return undefined;
  if (kind === "registry" && !CRATES_IO_NAME.test(name)) return undefined;
  if (
    checksum !== undefined &&
    (kind === "local" || typeof checksum !== "string" || !CHECKSUM.test(checksum))
  )
    return undefined;
  return { name, key, source: typeof source === "string" ? source : undefined, kind, dependencies };
}

function readPackageRows(rows: unknown): Map<string, CargoEntry> | CargoGap {
  const entries = new Map<string, CargoEntry>();
  if (rows === undefined) return entries;
  if (!Array.isArray(rows)) return malformed;
  if (rows.length > MAX_PACKAGES)
    return { status: "partial", reason: "Cargo lockfile exceeds the package inventory limit" };
  for (const row of rows) {
    if (scannerRecord(row) && typeof row.replace === "string" && row.replace.length > 0)
      return unsupportedReplacement;
    const entry = readEntry(row);
    if (!entry) return malformed;
    const previous = entries.get(entry.key);
    if (previous) return previous.source === entry.source ? malformed : ambiguousSource;
    entries.set(entry.key, entry);
  }
  return entries;
}

function hasDependency(
  dependency: string,
  entries: ReadonlyMap<string, CargoEntry>,
  nameCounts: ReadonlyMap<string, number>,
): boolean {
  const match = DEPENDENCY.exec(dependency);
  if (!match || match[0] !== dependency) return false;
  const [, name, version, source] = match;
  if (version === undefined) return nameCounts.get(name) === 1;
  const key = osvCargoIdentityKey(name, version);
  const entry = key ? entries.get(key) : undefined;
  return entry !== undefined && (source === undefined || source === entry.source);
}

function hasCompleteRows(entries: ReadonlyMap<string, CargoEntry>): boolean {
  const nameCounts = new Map<string, number>();
  for (const { name } of entries.values()) nameCounts.set(name, (nameCounts.get(name) ?? 0) + 1);
  for (const { dependencies } of entries.values()) {
    if (dependencies.some((dependency) => !hasDependency(dependency, entries, nameCounts)))
      return false;
  }
  return true;
}

function verifyLegacyChecksum(
  reference: string,
  checksum: string,
  entries: ReadonlyMap<string, CargoEntry>,
): CargoGap | undefined {
  if (checksum !== "<none>" && !CHECKSUM.test(checksum)) return malformed;
  const match = DEPENDENCY.exec(reference);
  if (!match || match[0] !== reference || !match[2] || !match[3]) return malformed;
  const [, name, version, source] = match;
  const identity = osvCargoIdentityKey(name, version);
  if (!identity || entries.get(identity)?.source !== source) return unresolvedDependency;
  return undefined;
}

function verifyMetadata(
  metadata: unknown,
  legacyEntries?: ReadonlyMap<string, CargoEntry>,
): CargoGap | undefined {
  if (metadata === undefined) return undefined;
  if (!scannerRecord(metadata)) return malformed;
  for (const [key, checksum] of Object.entries(metadata)) {
    if (key.length > 2 * MAX_SOURCE || typeof checksum !== "string" || checksum.length > MAX_SOURCE)
      return malformed;
    if (legacyEntries && key.startsWith("checksum ")) {
      const problem = verifyLegacyChecksum(key.slice("checksum ".length), checksum, legacyEntries);
      if (problem) return problem;
    }
  }
  return undefined;
}

function verifyUnusedPatches(patch: unknown): CargoGap | undefined {
  if (patch === undefined) return undefined;
  if (!scannerRecord(patch) || Object.keys(patch).some((key) => key !== "unused")) return malformed;
  const { unused } = patch;
  if (!Array.isArray(unused) || unused.length > MAX_PACKAGES) return malformed;
  if (unused.some((entry) => !readEntry(entry))) return malformed;
  return undefined;
}

function readLegacyRows(doc: Record<string, unknown>): Map<string, CargoEntry> | CargoGap {
  if (Object.keys(doc).some((key) => !LEGACY_HEADER_FIELDS.has(key))) return unsupportedLayout;
  if (doc.root === undefined && doc.package === undefined) return malformed;
  const entries = readPackageRows(doc.package);
  if (!(entries instanceof Map)) return entries;
  if (doc.root !== undefined) {
    const root = readEntry(doc.root);
    if (!root || root.kind !== "local" || entries.has(root.key)) return malformed;
    entries.set(root.key, root);
  }
  return verifyMetadata(doc.metadata, entries) ?? entries;
}

function readVersionedRows(doc: Record<string, unknown>): Map<string, CargoEntry> | CargoGap {
  if (typeof doc.version !== "bigint" || doc.version < 1n) return malformed;
  if (doc.version !== 3n && doc.version !== 4n) return unsupportedVersion;
  if (doc.root !== undefined) return malformed;
  if (Object.keys(doc).some((key) => !HEADER_FIELDS.has(key))) return unsupportedLayout;
  return verifyMetadata(doc.metadata) ?? readPackageRows(doc.package);
}

function collectInventory(entries: ReadonlyMap<string, CargoEntry>): CargoInventory {
  const registryKeys = new Set<string>();
  const localKeys = new Set<string>();
  let hasUnsupportedSources = false;
  for (const { kind, key } of entries.values()) {
    if (kind === "registry") registryKeys.add(key);
    else if (kind === "local") localKeys.add(key);
    else hasUnsupportedSources = true;
  }
  return { registryKeys, localKeys, hasUnsupportedSources };
}

function readLockDocument(bytes: Buffer): Record<string, unknown> | undefined {
  if (bytes.length === 0 || !isUtf8(bytes)) return undefined;
  try {
    return parse(bytes.toString("utf8"), {
      integersAsBigInt: true,
      maxDepth: 32,
      unsafeKeyBehaviour: "throw",
    });
  } catch {
    return undefined;
  }
}

/** Legacy root and checksum tables can describe package rows but cannot replace them. */
export function readOsvCargoLockInventory(bytes: Buffer): CargoInventory | CargoGap {
  if (bytes.length > MAX_LOCK_BYTES)
    return { status: "partial", reason: "Cargo lockfile exceeds the inventory byte limit" };
  const doc = readLockDocument(bytes);
  if (!doc || Object.keys(doc).length === 0) return malformed;
  const entries = doc.version === undefined ? readLegacyRows(doc) : readVersionedRows(doc);
  if (!(entries instanceof Map)) return entries;
  const patchGap = verifyUnusedPatches(doc.patch);
  if (patchGap) return patchGap;
  if (!hasCompleteRows(entries)) return unresolvedDependency;
  return collectInventory(entries);
}
