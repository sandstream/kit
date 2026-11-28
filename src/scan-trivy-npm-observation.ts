import { sep } from "node:path";
import { validatedFindingFile } from "./reported-source-evidence.js";
import { readObservedNpmLockfile, type NpmLockObservation } from "./scan-npm-lock-observation.js";
import { osvNpmLockLines } from "./scan-osv-npm-lock-lines.js";

export function trivyNpmTarget(target: unknown): string | undefined {
  const name = validatedFindingFile(target);
  if (!name) return undefined;
  const file = name.split(sep).join("/");
  if (/[\\:]/u.test(file)) return undefined;
  const parts = file.split("/");
  const basename = parts.at(-1);
  if (basename !== "package-lock.json" && basename !== "npm-shrinkwrap.json") return undefined;
  if (parts.some((part) => !part || part === "." || part === "..")) return undefined;
  if (sep === "\\" && parts.some((part) => /[ .]$/u.test(part))) return undefined;
  return file;
}

/** Load each reported, pre-observed lockfile at most once per scanner invocation. */
export function trivyNpmPackageLines(
  root: string,
  before: ReadonlyMap<string, NpmLockObservation>,
): (target: string) => ReadonlyMap<string, number> | undefined {
  const cache = new Map<string, ReadonlyMap<string, number> | undefined>();
  return (target) => {
    const file = trivyNpmTarget(target);
    if (!file) return undefined;
    const observation = before.get(file);
    if (!observation) return undefined;
    if (!cache.has(file)) {
      const bytes = readObservedNpmLockfile(root, file, observation);
      cache.set(file, bytes && osvNpmLockLines(bytes));
    }
    return cache.get(file);
  };
}
