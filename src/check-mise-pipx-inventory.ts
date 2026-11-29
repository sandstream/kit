import { lstatSync, opendirSync, realpathSync, type BigIntStats, type Dirent } from "node:fs";
import { isAbsolute, join } from "node:path";

import type { ScannerGap } from "./check-scanner-evidence.js";
import type { ToolConfig } from "./config.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const PREFIX = "pipx:";
const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const BACKEND_METADATA = new Set([".mise.backend", ".mise.backend.json", ".mise.backend.toml"]);
const METADATA_LIMIT = 128 * 1024;
const TOTAL_METADATA_BYTES = 8 * 1024 * 1024;
const TOOL_LIMIT = 16;
const DIRECTORY_LIMIT = 512;
const TOTAL_ENTRIES = 8192;

type Roots = { home: string; env: NodeJS.ProcessEnv };
type Directory = { path: string; stat: BigIntStats };
type ToolDistribution = { name: string; version: string };
type NoteGap = (gap: ScannerGap) => void;
type Observation = { remaining: number; remainingBytes: number; note: NoteGap };

const missing: ScannerGap = {
  status: "missing",
  reason: "the configured mise Python tool distribution was not found",
};
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "the configured mise Python tool uses an unsupported ref, version or layout",
};
const unavailable: ScannerGap = {
  status: "unavailable",
  reason: "the configured mise Python tool inventory could not be read or changed",
};
const malformed: ScannerGap = {
  status: "malformed",
  reason: "installed Python metadata does not verify the expected distribution and version",
};
const directOrigin: ScannerGap = {
  status: "unsupported",
  reason: "an installed Python distribution records a direct origin",
};
const ambiguous: ScannerGap = {
  status: "partial",
  reason: "multiple installed locations claim the configured Python distribution",
};
const limited: ScannerGap = {
  status: "partial",
  reason: "the configured mise Python tool inventory reached a read limit",
};

class InventoryError extends Error {
  constructor(readonly gap: ScannerGap) {
    super(gap.reason);
  }
}

function describe(error: unknown): ScannerGap {
  return error instanceof InventoryError ? error.gap : unavailable;
}

function physicalDirectory(path: string): Directory | undefined {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) return undefined;
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new InventoryError(unsupported);
  return { path, stat };
}

function verifyDirectories(dirs: Directory[]): void {
  for (const before of dirs) {
    const after = physicalDirectory(before.path);
    if (!after || !sameFileObservation(before.stat, after.stat)) {
      throw new InventoryError(unavailable);
    }
  }
}

function below(parent: Directory[], parts: string[]): Directory[] | undefined {
  const dirs = [...parent];
  for (const part of parts) {
    const next = physicalDirectory(join(dirs.at(-1)!.path, part));
    if (!next) return undefined;
    dirs.push(next);
  }
  return dirs;
}

function installs({ home, env }: Roots): Directory[] {
  const data =
    env.MISE_DATA_DIR || join(env.XDG_DATA_HOME || join(home, ".local", "share"), "mise");
  const path = env.MISE_INSTALLS_DIR || join(data, "installs");
  if (!isAbsolute(path)) throw new InventoryError(unsupported);
  const observed = physicalDirectory(path);
  if (!observed) throw new InventoryError(missing);
  const canonical = physicalDirectory(realpathSync.native(path));
  if (!canonical || !sameFileObservation(observed.stat, canonical.stat)) {
    throw new InventoryError(unavailable);
  }
  return [observed, canonical];
}

function readEntries(dirs: Directory[], observations: Observation): Dirent[] {
  verifyDirectories(dirs);
  const dir = opendirSync(dirs.at(-1)!.path);
  const entries: Dirent[] = [];
  try {
    for (let entry = dir.readSync(); entry; entry = dir.readSync()) {
      if (entries.length === DIRECTORY_LIMIT || observations.remaining === 0) {
        observations.note(limited);
        break;
      }
      observations.remaining--;
      entries.push(entry);
    }
  } finally {
    dir.closeSync();
  }
  verifyDirectories(dirs);
  return entries;
}

function physicalFile(path: string): BigIntStats | undefined {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (stat && (!stat.isFile() || stat.isSymbolicLink())) throw new InventoryError(unsupported);
  return stat;
}

function pep503(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

function validVersion(version: string): boolean {
  return version.length <= 64 && VERSION.test(version);
}

const IDENTITY_HEADERS = new Set(["metadata-version", "name", "version"]);

function identityHeaders(bytes: Buffer): Map<string, string> {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const [header] = text.split(/\r?\n\r?\n/, 1);
  const fields = new Map<string, string>();
  let current: string | undefined;
  for (const line of header.trimEnd().split(/\r?\n/)) {
    if (/^[ \t]/.test(line)) {
      if (!current || IDENTITY_HEADERS.has(current)) throw new InventoryError(malformed);
      continue;
    }
    const field = /^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$/.exec(line);
    if (!field) throw new InventoryError(malformed);
    current = field[1].toLowerCase();
    if (IDENTITY_HEADERS.has(current)) {
      if (fields.has(current)) throw new InventoryError(malformed);
      fields.set(current, field[2].trim());
    }
  }
  return fields;
}

function metadataMatches(bytes: Buffer, name: string, version: string): boolean {
  let headers: Map<string, string>;
  try {
    headers = identityHeaders(bytes);
  } catch {
    return false;
  }
  const readName = headers.get("name");
  return (
    /^[12]\.\d$/.test(headers.get("metadata-version") ?? "") &&
    readName !== undefined &&
    /^[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*$/.test(readName) &&
    pep503(readName) === name &&
    headers.get("version") === version
  );
}

function observeDistribution(
  dirs: Directory[],
  name: string,
  version: string,
  observations: Observation,
): void {
  const root = dirs.at(-1)!.path;
  if (lstatSync(join(root, "direct_url.json"), { throwIfNoEntry: false })) {
    throw new InventoryError(directOrigin);
  }
  const path = join(root, "METADATA");
  const stat = physicalFile(path);
  if (!stat) throw new InventoryError(missing);
  const limit = Math.min(METADATA_LIMIT, observations.remainingBytes);
  if (stat.size > BigInt(limit)) throw new InventoryError(limited);
  observations.remainingBytes -= Number(stat.size);
  verifyDirectories(dirs);
  const bytes = readRegularFileBytesIfPresent(path, limit, stat);
  verifyDirectories(dirs);
  if (!bytes) throw new InventoryError(unavailable);
  if (!metadataMatches(bytes, name, version)) throw new InventoryError(malformed);
}

function looksLikeDistribution(entry: string, name: string): boolean {
  const lower = entry.toLowerCase();
  if (!lower.endsWith(".dist-info")) return false;
  return lower.startsWith(name + "-") || lower.startsWith(name.replaceAll("-", "_") + "-");
}

function observeSite(
  dirs: Directory[],
  name: string,
  version: string,
  observations: Observation,
): number {
  const expected = `${name.replaceAll("-", "_")}-${version}.dist-info`;
  let matches = 0;
  for (const entry of readEntries(dirs, observations)) {
    if (!looksLikeDistribution(entry.name, name)) continue;
    if (entry.name !== expected) {
      observations.note(malformed);
      continue;
    }
    try {
      const metadata = below(dirs, [entry.name]);
      if (!metadata) throw new InventoryError(missing);
      observeDistribution(metadata, name, version, observations);
      matches++;
    } catch (error) {
      observations.note(describe(error));
    }
  }
  return matches;
}

function observeEnvironment(
  dirs: Directory[],
  name: string,
  version: string,
  observations: Observation,
): number {
  const marker = join(dirs.at(-1)!.path, "pyvenv.cfg");
  if (!physicalFile(marker)) throw new InventoryError(unsupported);
  const lib = below(dirs, ["lib"]);
  if (!lib) throw new InventoryError(unsupported);
  let matches = 0;
  for (const entry of readEntries(lib, observations)) {
    if (!/^python\d/.test(entry.name)) continue;
    if (!/^python3\.\d{1,2}$/.test(entry.name)) {
      observations.note(unsupported);
      continue;
    }
    try {
      const site = below(lib, [entry.name, "site-packages"]);
      if (!site) throw new InventoryError(unsupported);
      matches += observeSite(site, name, version, observations);
    } catch (error) {
      observations.note(describe(error));
    }
  }
  return matches;
}

function observeVersion(
  dirs: Directory[],
  name: string,
  version: string,
  observations: Observation,
): ToolDistribution | undefined {
  const slot = below(dirs, [version]);
  if (!slot) throw new InventoryError(missing);
  const incomplete = join(slot.at(-1)!.path, "incomplete");
  if (lstatSync(incomplete, { throwIfNoEntry: false })) throw new InventoryError(unavailable);
  let matches = 0;
  for (const layout of [[name], ["venvs", name]]) {
    try {
      const env = below(slot, layout);
      if (!env) continue;
      const count = observeEnvironment(env, name, version, observations);
      if (!count) observations.note(missing);
      matches += count;
    } catch (error) {
      observations.note(describe(error));
    }
  }
  if (!matches) return undefined;
  if (matches > 1) observations.note(ambiguous);
  return { name, version };
}

function versions(dirs: Directory[], pin: string, observations: Observation): string[] {
  if (pin !== "latest") {
    if (!validVersion(pin)) throw new InventoryError(unsupported);
    return [pin];
  }
  const selected: string[] = [];
  for (const entry of readEntries(dirs, observations)) {
    if (validVersion(entry.name)) selected.push(entry.name);
    else if (!entry.isFile() || !BACKEND_METADATA.has(entry.name)) observations.note(unsupported);
  }
  return selected.sort();
}

function readTool(
  root: Directory[],
  name: string,
  pin: string,
  observations: Observation,
): ToolDistribution[] {
  const dir = below(root, ["pipx-" + name]);
  if (!dir) throw new InventoryError(missing);
  const packages: ToolDistribution[] = [];
  for (const version of versions(dir, pin, observations)) {
    if (observations.remaining === 0) {
      observations.note(limited);
      break;
    }
    observations.remaining--;
    try {
      const installed = observeVersion(dir, name, version, observations);
      if (installed) packages.push(installed);
      else observations.note(missing);
    } catch (error) {
      observations.note(describe(error));
    }
  }
  if (!packages.length) observations.note(missing);
  return packages;
}

export function hasConfiguredMisePipxTools(tools?: ToolConfig): boolean {
  return Object.keys(tools ?? {}).some((ref) => ref.startsWith(PREFIX));
}

/** Observe only the directly configured distributions in the physical mise environments. */
export function inventoryMisePipxTools(
  tools: ToolConfig | undefined,
  roots: Roots,
  noteGap?: NoteGap,
): ToolDistribution[] {
  const refs = Object.keys(tools ?? {}).filter((ref) => ref.startsWith(PREFIX));
  if (!refs.length || !tools) return [];
  const gaps = new Map<string, ScannerGap>();
  const observations: Observation = {
    remaining: TOTAL_ENTRIES,
    remainingBytes: TOTAL_METADATA_BYTES,
    note: (gap) => {
      gaps.set(gap.reason, gap);
    },
  };
  const packages: ToolDistribution[] = [];
  if (refs.length > TOOL_LIMIT) observations.note(limited);
  try {
    const root = installs(roots);
    for (const ref of refs.slice(0, TOOL_LIMIT)) {
      const name = ref.slice(PREFIX.length);
      try {
        if (name.length > 100 || !NAME.test(name)) throw new InventoryError(unsupported);
        packages.push(...readTool(root, name, tools[ref], observations));
      } catch (error) {
        observations.note(describe(error));
      }
    }
  } catch (error) {
    observations.note(describe(error));
  }
  const [first] = gaps.values();
  if (first) {
    const status = packages.length || gaps.size > 1 ? "partial" : first.status;
    noteGap?.({ status, reason: [...gaps.keys()].join(". ") });
  }
  return packages;
}
