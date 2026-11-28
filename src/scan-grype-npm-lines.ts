import { scannerRecord } from "./check-scanner-evidence.js";
import { locateJsonPathLines } from "./json-property-lines.js";
import { legacyNpmIdentity, verifiedLegacyNpmIdentity } from "./npm-audit-identity.js";
import { parseJsonObject } from "./utils/json-object.js";

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
const LOCK_FIELDS = ["lockfileVersion", "dependencies"];
const PACKAGE_FIELDS = ["dependencies", "from", "integrity", "name", "resolved", "version"];

type DependencyList = { entries: Record<string, unknown>; path: readonly string[] };

function hasGoKeyAlias(record: Record<string, unknown>, fields: readonly string[]): boolean {
  return Object.keys(record).some((key) => {
    const folded = key.toLowerCase().replaceAll("\u017f", "s");
    return fields.some((field) => field !== key && field.toLowerCase() === folded);
  });
}

function packageKey(name: string, version: string): string {
  return JSON.stringify([name, version]);
}

function packagePaths(dependencies: Record<string, unknown>) {
  const pending: DependencyList[] = [{ entries: dependencies, path: ["dependencies"] }];
  const paths = new Map<string, readonly string[] | undefined>();

  for (const { entries, path } of pending) {
    for (const [slot, row] of Object.entries(entries)) {
      if (!scannerRecord(row) || hasGoKeyAlias(row, PACKAGE_FIELDS)) return undefined;
      const location = [...path, slot];
      addPackagePath(paths, slot, row, location);

      if (row.dependencies === undefined) continue;
      if (!scannerRecord(row.dependencies)) return undefined;
      pending.push({ entries: row.dependencies, path: [...location, "dependencies"] });
    }
  }
  return paths;
}

function addPackagePath(
  paths: Map<string, readonly string[] | undefined>,
  slot: string,
  row: Record<string, unknown>,
  location: readonly string[],
): void {
  const identity = legacyNpmIdentity(slot, row.version);
  if (!identity) return;
  const key = packageKey(identity.name, identity.version);
  const supportedName = row.name === undefined || row.name === identity.name;
  const unique = !paths.has(key) && supportedName && verifiedLegacyNpmIdentity(slot, row);
  paths.set(key, unique ? location : undefined);
  if (slot !== identity.name) {
    // An alias slot can make a same-version package name ambiguous.
    paths.set(packageKey(slot, identity.version), undefined);
  }
}

/** Locate versioned package rows in an unambiguous legacy npm lockfile. */
export function grypeLegacyNpmLockLines(bytes: Buffer): Map<string, number> | undefined {
  const parsed = parseJsonObject(bytes, MAX_LOCK_BYTES);
  if ("issues" in parsed) return undefined;
  const lock = parsed.value;
  if (lock.lockfileVersion !== 1 || hasGoKeyAlias(lock, LOCK_FIELDS)) return undefined;
  if (!scannerRecord(lock.dependencies)) return undefined;
  const paths = packagePaths(lock.dependencies);
  if (!paths) return undefined;

  const unique = [...paths].filter((entry): entry is [string, readonly string[]] => {
    return entry[1] !== undefined;
  });
  const positions = locateJsonPathLines(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    unique.map(([, path]) => path),
  );
  if (!positions) return undefined;

  const lines = new Map<string, number>();
  for (const [index, [key]] of unique.entries()) {
    const line = positions[index];
    if (line !== undefined) lines.set(key, line);
  }
  return lines;
}
