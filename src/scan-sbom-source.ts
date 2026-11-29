import { realpathSync } from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, relative, sep } from "node:path";
import { validatedFindingFile } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { sameIdentity } from "./utils/same-file.js";

export async function sbomSnapshot(file: string) {
  try {
    const stat = await lstat(file, { bigint: true });
    if (stat.isFile()) return { stat, path: await realpath(file) };
  } catch {
    return undefined;
  }
  return undefined;
}

export type SbomSnapshot = NonNullable<Awaited<ReturnType<typeof sbomSnapshot>>>;

export function sameSbom(before: SbomSnapshot, after: SbomSnapshot | undefined): boolean {
  return (
    !!after &&
    before.path === after.path &&
    sameIdentity(before.stat, after.stat) &&
    before.stat.size === after.stat.size &&
    before.stat.mtimeNs === after.stat.mtimeNs &&
    before.stat.ctimeNs === after.stat.ctimeNs
  );
}

function inside(root: string, name: string): boolean {
  const path = relative(root, name);
  return path !== "" && path !== ".." && !path.startsWith(".." + sep) && !isAbsolute(path);
}

export function observedSbomBytes(path: string, observation: SbomSnapshot): Buffer | undefined {
  try {
    if (realpathSync(path) !== observation.path) return undefined;
    const bytes = readRegularFileBytesIfPresent(path, undefined, observation.stat);
    return bytes && realpathSync(path) === observation.path ? bytes : undefined;
  } catch {
    return undefined;
  }
}

export function sbomFileLabel(
  cwd: string,
  expected: string,
  before: SbomSnapshot,
): string | undefined {
  try {
    if (inside(cwd, expected) && inside(realpathSync(cwd), before.path))
      return validatedFindingFile(relative(cwd, expected).split(sep).join("/"));
  } catch {
    return undefined;
  }
}

export function readVersionedSbomPurl(value: unknown) {
  if (typeof value !== "string") return undefined;
  const parts = /^pkg:([a-z][a-z0-9.+-]*)\/([^?#\s]+)@([^/?#\s]+)(?:[?#].*)?$/.exec(value);
  if (!parts) return undefined;
  try {
    return {
      ecosystem: parts[1],
      name: decodeURIComponent(parts[2]),
      version: decodeURIComponent(parts[3]),
    };
  } catch {
    return undefined;
  }
}
