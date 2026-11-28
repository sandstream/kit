import { createHash } from "node:crypto";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { opendir, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { readRegularFileDigest, sameFileObservation } from "./regular-file-digest.js";

const LOCK_NAMES = new Set(["package-lock.json", "npm-shrinkwrap.json"]);
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_DEPTH = 16;
const MAX_ENTRIES = 10_000;
const MAX_LABEL_LENGTH = 1024;
const decodeName = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type GrypeNpmLockObservation = { stat: BigIntStats; sha256: string };

interface Directory {
  path: string;
  label: string;
  depth: number;
}

interface Observation {
  files: Map<string, GrypeNpmLockObservation>;
  remainingEntries: number;
  remainingBytes: number;
}

function entryName(raw: string): string | undefined {
  try {
    return decodeName.decode(Buffer.from(raw, "latin1"));
  } catch {
    return undefined;
  }
}

function observeFile(path: string, label: string, observation: Observation): void {
  try {
    const stat = lstatSync(path, { bigint: true });
    if (realpathSync(path) !== path) return;
    if (!stat.isFile() || stat.size > BigInt(MAX_FILE_BYTES)) return;
    // Reserve the extra byte that the digest reader uses to check for growth.
    const charge = Number(stat.size) + 1;
    if (charge > observation.remainingBytes) return;
    observation.remainingBytes -= charge;
    const { sha256 } = readRegularFileDigest(path, stat, MAX_FILE_BYTES);
    if (realpathSync(path) === path) observation.files.set(label, { stat, sha256 });
  } catch {
    // An unobserved lockfile cannot supply an exact source position.
  }
}

async function observeDirectory(
  directory: Directory,
  pending: Directory[],
  observation: Observation,
): Promise<void> {
  try {
    if ((await realpath(directory.path)) !== directory.path) return;
    const handle = await opendir(directory.path, { encoding: "latin1" });
    for await (const entry of handle) {
      if (observation.remainingEntries === 0 || observation.remainingBytes === 0) break;
      observation.remainingEntries--;
      const name = entryName(entry.name);
      if (!name || name.includes("\\")) continue;
      const label = directory.label + name;
      if (label.length > MAX_LABEL_LENGTH) continue;
      const path = join(directory.path, name);
      if (entry.isFile() && LOCK_NAMES.has(name)) observeFile(path, label, observation);
      if (entry.isDirectory() && directory.depth < MAX_DEPTH) {
        pending.push({ path, label: label + "/", depth: directory.depth + 1 });
      }
    }
  } catch {
    // Continue other directories when this directory cannot be read.
  }
}

/** Observe bounded local lockfile input before Grype runs. */
export async function observeGrypeNpmLockfiles(
  root: string,
): Promise<ReadonlyMap<string, GrypeNpmLockObservation>> {
  const files = new Map<string, GrypeNpmLockObservation>();
  const observation = { files, remainingEntries: MAX_ENTRIES, remainingBytes: MAX_TOTAL_BYTES };
  const pending: Directory[] = [{ path: resolve(root), label: "", depth: 0 }];
  // Each directory appends its children after the other directories at its depth.
  for (const directory of pending) {
    if (observation.remainingEntries === 0 || observation.remainingBytes === 0) break;
    await observeDirectory(directory, pending, observation);
  }
  return files;
}

export function matchesGrypeNpmLockObservation(
  before: GrypeNpmLockObservation | undefined,
  current: BigIntStats,
  bytes: Buffer,
): boolean {
  return (
    before !== undefined &&
    sameFileObservation(before.stat, current) &&
    before.sha256 === createHash("sha256").update(bytes).digest("hex")
  );
}
