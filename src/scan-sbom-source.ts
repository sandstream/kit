import { lstat, realpath } from "node:fs/promises";
import { resolve } from "node:path";
import { sameIdentity } from "./utils/same-file.js";

export async function sbomSnapshot(file: string) {
  try {
    const stat = await lstat(file, { bigint: true });
    if (!stat.isFile()) return undefined;
    const path = await realpath(file);
    if (sameIdentity(stat, await lstat(path, { bigint: true }))) return { stat, path };
  } catch {
    return undefined;
  }
  return undefined;
}

export type SbomSnapshot = NonNullable<Awaited<ReturnType<typeof sbomSnapshot>>>;

function sameSbomFile(before: SbomSnapshot, after: SbomSnapshot): boolean {
  return (
    sameIdentity(before.stat, after.stat) &&
    before.stat.size === after.stat.size &&
    before.stat.mtimeNs === after.stat.mtimeNs &&
    before.stat.ctimeNs === after.stat.ctimeNs
  );
}

export function sameSbom(before: SbomSnapshot, after: SbomSnapshot | undefined): boolean {
  return !!after && before.path === after.path && sameSbomFile(before, after);
}

export async function matchesReportedSbom(
  cwd: string,
  input: string,
  expected: string,
  before: SbomSnapshot,
): Promise<boolean> {
  const reported = resolve(cwd, input);
  const accepted = [expected, before.path];
  if (accepted.includes(reported)) return true;
  // File systems can differ on case sensitivity. Check that a case variant is the same file.
  if (!accepted.some((path) => path.toLowerCase() === reported.toLowerCase())) return false;
  const observed = await sbomSnapshot(reported);
  return !!observed && sameSbomFile(before, observed);
}
