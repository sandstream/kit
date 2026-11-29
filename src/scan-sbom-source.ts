import { realpathSync } from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { validatedFindingFile } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { sameIdentity } from "./utils/same-file.js";

export const MAX_CYCLONEDX_SBOM_BYTES = 64 * 1024 * 1024;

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

export function matchesSbomFile(
  cwd: string,
  expected: string,
  snapshot: SbomSnapshot,
  reported: string,
): boolean {
  const normal = resolve(cwd, reported);
  if (relative(expected, normal) && relative(snapshot.path, normal)) return false;
  try {
    // Preserve the actual traversal order of symlinks and parent segments.
    const actual = realpathSync.native(isAbsolute(reported) ? reported : cwd + sep + reported);
    return relative(snapshot.path, actual) === "";
  } catch {
    return false;
  }
}

function inside(root: string, name: string): boolean {
  const path = relative(root, name);
  return path !== "" && path !== ".." && !path.startsWith(".." + sep) && !isAbsolute(path);
}

export function observedSbomBytes(
  path: string,
  observation: SbomSnapshot,
  maxBytes?: number,
): Buffer | undefined {
  try {
    if (realpathSync(path) !== observation.path) return undefined;
    const bytes = readRegularFileBytesIfPresent(path, maxBytes, observation.stat);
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

function validPurlQualifiers(query: string | undefined): boolean {
  if (!query) return true;
  const keys = new Set<string>();
  for (const qualifier of query.split("&")) {
    const parts = /^([a-z._-][a-z0-9._-]*)=([^;]+)$/i.exec(qualifier);
    if (!parts) return false;
    const key = parts[1].toLowerCase();
    if (keys.has(key)) return false;
    decodeURIComponent(parts[2]);
    keys.add(key);
  }
  return true;
}

export function readVersionedSbomPurl(value: unknown) {
  if (typeof value !== "string") return undefined;
  const parts =
    /^pkg:([a-z][a-z0-9.+-]*)\/([^?#\s]+)@([^/?#\s]+)(?:\?([^#\s]*))?(?:#([^#\s]*))?$/.exec(value);
  if (!parts || parts[0] !== value) return undefined;
  try {
    if (!validPurlQualifiers(parts[4])) return undefined;
    const subpath = decodeURIComponent(parts[5] ?? "").split("/");
    if (subpath.some((segment) => segment === "." || segment === "..")) return undefined;
    return {
      ecosystem: parts[1],
      name: decodeURIComponent(parts[2]),
      version: decodeURIComponent(parts[3]),
    };
  } catch {
    return undefined;
  }
}
