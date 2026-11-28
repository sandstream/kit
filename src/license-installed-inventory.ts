import { createHash } from "node:crypto";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { scannerRecord, type ScannerReportGap } from "./check-scanner-evidence.js";
import { exactNpmVersion } from "./incoming-trust/npm-artifact.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";
import { sameIdentity } from "./utils/same-file.js";

const MAX_PACKAGE_JSON_BYTES = 1024 * 1024;
const MAX_INVENTORY_BYTES = 32 * MAX_PACKAGE_JSON_BYTES;
const MAX_ENTRIES = 16_384;
const MAX_PACKAGES = 4096;
const MAX_EDGES = 32_768;
const MAX_DEPTH = 64;

export interface LicenseInventory {
  paths: ReadonlyMap<string, string>;
  observation: string;
  gap?: ScannerReportGap;
}

type InventoryReader = {
  root: string;
  remainingBytes: number;
  entries: Map<string, BigIntStats | undefined>;
  manifests: Map<string, string>;
};

class InventoryGap extends Error {
  constructor(readonly status: ScannerReportGap) {
    super(status);
  }
}

function entryAt(path: string): BigIntStats | undefined {
  return lstatSync(path, { bigint: true, throwIfNoEntry: false });
}

function observedEntry(path: string, reader: InventoryReader): BigIntStats | undefined {
  if (reader.entries.has(path)) return reader.entries.get(path);
  if (relative(reader.root, path) !== "") {
    const parent = observedEntry(dirname(path), reader);
    if (!parent) return undefined;
    if (!parent.isDirectory()) throw new InventoryGap("unsupported");
  }
  if (reader.entries.size >= MAX_ENTRIES) throw new InventoryGap("unsupported");
  const entry = entryAt(path);
  if (entry?.isSymbolicLink()) throw new InventoryGap("unsupported");
  reader.entries.set(path, entry);
  return entry;
}

function canonicalPath(path: string, mismatch: ScannerReportGap): string {
  let actual: string;
  try {
    actual = realpathSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP")
      throw new InventoryGap("partial");
    throw error;
  }
  if (relative(path, actual) !== "") throw new InventoryGap(mismatch);
  return actual;
}

function readManifest(directory: string, reader: InventoryReader) {
  const path = join(directory, "package.json");
  const entry = observedEntry(path, reader);
  if (!entry) throw new InventoryGap("partial");
  if (!entry.isFile()) throw new InventoryGap("unsupported");
  const actual = canonicalPath(path, "unsupported");
  const limit = Math.min(reader.remainingBytes, MAX_PACKAGE_JSON_BYTES);
  if (entry.size > BigInt(limit)) throw new InventoryGap("unsupported");
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(path, limit, entry);
  } catch (error) {
    if (error instanceof Error && !error.cause) throw new InventoryGap("partial");
    throw error;
  }
  if (!bytes) throw new InventoryGap("partial");
  canonicalPath(path, "partial");
  const parsed = parseJsonObject(bytes, MAX_PACKAGE_JSON_BYTES);
  if ("issues" in parsed) {
    const limited = parsed.issues.some(({ code }) => code === "input-limit");
    throw new InventoryGap(limited ? "unsupported" : "malformed");
  }
  reader.remainingBytes -= bytes.length;
  reader.manifests.set(path, createHash("sha256").update(bytes).digest("hex"));
  return { manifest: parsed.value, installedPath: dirname(actual) };
}

function packageIdentity(manifest: Record<string, unknown>): { name: string; key: string } {
  const { name, version } = manifest;
  if (typeof name !== "string" || name.length > 214 || !packageName(name))
    throw new InventoryGap("malformed");
  if (typeof version !== "string" || !exactNpmVersion(version)) throw new InventoryGap("malformed");
  return { name, key: `${name}@${version}` };
}

type Dependency = { slot: string; name: string; optional: boolean };

function dependencyName(slot: string, rawSpec: unknown): string {
  if (slot.length > 214 || !packageName(slot) || typeof rawSpec !== "string" || !rawSpec.trim())
    throw new InventoryGap("malformed");
  const spec = rawSpec.trim();
  if (/^(?:file:|link:|portal:|workspace:|patch:|[./\\])/.test(spec))
    throw new InventoryGap("unsupported");
  if (!spec.startsWith("npm:")) return slot;
  const alias = /^npm:((?:@[^/]+\/)?[^@]+)(?:@.+)?$/.exec(spec)?.[1];
  if (!alias || !packageName(alias) || alias.length > 214) throw new InventoryGap("malformed");
  return alias;
}

function optionalPeer(value: unknown, name: string): boolean {
  if (value === undefined) return false;
  if (!scannerRecord(value)) throw new InventoryGap("malformed");
  if (!Object.hasOwn(value, name)) return false;
  const meta = value[name];
  if (!scannerRecord(meta) || (meta.optional !== undefined && typeof meta.optional !== "boolean"))
    throw new InventoryGap("malformed");
  return meta.optional === true;
}

function dependencies(manifest: Record<string, unknown>): Dependency[] {
  const entries = new Map<string, Dependency>();
  for (const section of ["peerDependencies", "dependencies", "optionalDependencies"]) {
    const raw = manifest[section];
    if (raw === undefined) continue;
    if (!scannerRecord(raw)) throw new InventoryGap("malformed");
    for (const [slot, spec] of Object.entries(raw)) {
      entries.set(slot, {
        slot,
        name: dependencyName(slot, spec),
        optional:
          section === "optionalDependencies" ||
          (section === "peerDependencies" && optionalPeer(manifest.peerDependenciesMeta, slot)),
      });
    }
  }
  return [...entries.values()];
}

/** Look up nested slots first and climb only to the selected project root. */
function dependencyDirectory(
  directory: string,
  dependency: Dependency,
  reader: InventoryReader,
): string | undefined {
  let ancestor = directory;
  for (let depth = 0; depth < MAX_DEPTH; depth++) {
    const atRoot = relative(reader.root, ancestor) === "";
    if (atRoot || basename(ancestor) !== "node_modules") {
      const candidate = join(ancestor, "node_modules", ...dependency.slot.split("/"));
      const entry = observedEntry(candidate, reader);
      if (entry) {
        if (!entry.isDirectory()) throw new InventoryGap("unsupported");
        return candidate;
      }
    }
    if (atRoot) {
      if (!dependency.optional) throw new InventoryGap("partial");
      return undefined;
    }
    ancestor = dirname(ancestor);
  }
  throw new InventoryGap("unsupported");
}

function requireSupportedLayout(manifest: Record<string, unknown>, reader: InventoryReader): void {
  if (manifest.name === undefined || manifest.version === undefined)
    throw new InventoryGap("unsupported");
  for (const pnp of [".pnp.cjs", ".pnp.js", ".pnp.loader.mjs"]) {
    if (observedEntry(join(reader.root, pnp), reader)) throw new InventoryGap("unsupported");
  }
}

function collectPackages(reader: InventoryReader, paths: Map<string, string>): void {
  const identities = new Map<string, string>();
  const pending: { directory: string; name?: string; depth: number }[] = [
    { directory: reader.root, depth: 0 },
  ];
  let edgeCount = 0;
  for (const node of pending) {
    const { directory, name, depth } = node;
    const location = relative(reader.root, directory);
    const known = identities.get(location);
    if (known) {
      if (name !== known) throw new InventoryGap("partial");
      continue;
    }
    if (identities.size >= MAX_PACKAGES || depth >= MAX_DEPTH)
      throw new InventoryGap("unsupported");
    const { manifest, installedPath } = readManifest(directory, reader);
    if (location === "") requireSupportedLayout(manifest, reader);
    const identity = packageIdentity(manifest);
    if (name !== undefined && name !== identity.name) throw new InventoryGap("partial");
    // The scanner reports one row per name and version, even across different installs.
    if (paths.has(identity.key)) throw new InventoryGap("unsupported");
    identities.set(location, identity.name);
    paths.set(identity.key, installedPath);
    const edges = dependencies(manifest);
    edgeCount += edges.length;
    if (edgeCount > MAX_EDGES) throw new InventoryGap("unsupported");
    for (const dependency of edges) {
      const target = dependencyDirectory(directory, dependency, reader);
      if (target) pending.push({ directory: target, name: dependency.name, depth: depth + 1 });
    }
  }
}

function inventoryObservation(reader: InventoryReader): string {
  const hash = createHash("sha256");
  for (const [path, before] of [...reader.entries.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const after = entryAt(path);
    const location = relative(reader.root, path);
    if (!before && !after) {
      hash.update(JSON.stringify([location, "absent"]));
      continue;
    }
    if (!before || !after || !sameIdentity(before, after)) throw new InventoryGap("partial");
    if (before.isDirectory()) {
      if (!after.isDirectory()) throw new InventoryGap("partial");
      hash.update(JSON.stringify([location, "dir", before.dev.toString(), before.ino.toString()]));
      continue;
    }
    if (!sameFileObservation(before, after)) throw new InventoryGap("partial");
    hash.update(
      JSON.stringify([
        location,
        before.dev.toString(),
        before.ino.toString(),
        before.mtimeNs.toString(),
        before.ctimeNs.toString(),
        reader.manifests.get(path),
      ]),
    );
  }
  return hash.digest("hex");
}

/** Observe the installed production graph with bounded reads and no package-manager process. */
export function readLicenseInventory(root: string): LicenseInventory {
  const paths = new Map<string, string>();
  try {
    const reader = {
      root: realpathSync(root),
      remainingBytes: MAX_INVENTORY_BYTES,
      entries: new Map<string, BigIntStats | undefined>(),
      manifests: new Map<string, string>(),
    };
    collectPackages(reader, paths);
    return { paths, observation: inventoryObservation(reader) };
  } catch (error) {
    return {
      paths,
      observation: "",
      gap: error instanceof InventoryGap ? error.status : "unavailable",
    };
  }
}
