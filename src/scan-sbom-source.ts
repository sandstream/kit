import { lstat, realpath } from "node:fs/promises";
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
