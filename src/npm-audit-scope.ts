import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { join } from "node:path";
import {
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerGap,
} from "./check-scanner-evidence.js";
import { exactNpmVersion } from "./incoming-trust/npm-artifact.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import {
  npmAuditArgs,
  npmAuditGap,
  npmFindingSources,
  readNpmAuditReport,
  type NpmAuditLockRow,
} from "./npm-audit-report.js";
import { entryExists, readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

type Lockfile = "npm-shrinkwrap.json" | "package-lock.json";
type ObservedFile = {
  bytes: Buffer;
  observation: BigIntStats;
};
type Inventory = { inventory: number; unverified: number };
export type NpmAuditScope = ObservedFile &
  Inventory & { file: Lockfile; workspaces: ReadonlyMap<string, ObservedFile> };

/** npm loads npm-shrinkwrap.json first when both are present. */
export function npmAuditLockfile(root: string): Lockfile | undefined {
  if (entryExists(join(root, "npm-shrinkwrap.json"))) return "npm-shrinkwrap.json";
  if (entryExists(join(root, "package-lock.json"))) return "package-lock.json";
  return undefined;
}

function installedName(path: string): string | undefined {
  return /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path)?.[1];
}

function packageVersion(version: unknown): version is string {
  return typeof version === "string" && exactNpmVersion(version.replace(/^v/, ""));
}

function legacyIdentity(key: string, value: unknown) {
  if (typeof value !== "string" || !packageName(key)) return undefined;
  const alias = value.startsWith("npm:") ? value.slice(4).lastIndexOf("@") : -1;
  const name = alias > 0 ? value.slice(4, alias + 4) : key;
  const version = alias > 0 ? value.slice(alias + 5) : value;
  return packageName(name) && packageVersion(version) ? { name, version } : undefined;
}

function matchingLegacyArchive(name: string, version: string, value: unknown): boolean {
  if (typeof value !== "string" || !/^https?:\/\//.test(value) || /[?#\\%]/.test(value))
    return false;
  const url = new URL(value);
  const archive = `${name.split("/").at(-1)}-${version}.tgz`;
  return url.pathname.includes("/-/")
    ? url.pathname.endsWith(`/${name}/-/${archive}`)
    : url.pathname.endsWith(`/${archive}`);
}

function legacyPackageVerified(key: string, row: Record<string, unknown>): boolean {
  const identity = legacyIdentity(key, row.version);
  if (!identity) return false;
  if (reportText(row.integrity)) return true;
  if (row.from === `${key}@${identity.version}`) return true;
  if (row.from !== undefined) return false;
  if (row.resolved === undefined) return true;
  try {
    return matchingLegacyArchive(identity.name, identity.version, row.resolved);
  } catch {
    return false;
  }
}

function legacyInventory(dependencies: unknown): Inventory | undefined {
  if (dependencies === undefined) return { inventory: 0, unverified: 0 };
  if (!scannerRecord(dependencies)) return undefined;
  const pending = Object.entries(dependencies);
  let unverified = 0;
  for (const [key, value] of pending) {
    if (!scannerRecord(value)) return undefined;
    if (!legacyPackageVerified(key, value)) unverified++;
    if (value.dependencies === undefined) continue;
    if (!scannerRecord(value.dependencies)) return undefined;
    for (const dependency of Object.entries(value.dependencies)) pending.push(dependency);
  }
  return { inventory: pending.length, unverified };
}

function versionedPackage(path: string, row: unknown): row is { name?: string; version: string } {
  if (!scannerRecord(row) || !packageVersion(row.version)) return false;
  if (row.link !== undefined && row.link !== false) return false;
  const name = row.name ?? installedName(path);
  return typeof name === "string" && packageName(name);
}

function workspaceReader(root: string, expected?: NpmAuditScope) {
  const workspaceFiles = new Map<string, ObservedFile>();
  const metadata = new Map<string, unknown>();
  let budget = 32 * 1024 * 1024;
  const read = (path: string) => {
    const prior = expected?.workspaces.get(path);
    if ((expected && !prior) || budget === 0) return undefined;
    try {
      const file = join(realpathSync(root), path, "package.json");
      if (realpathSync(file) !== file) return undefined;
      const observation = prior?.observation ?? lstatSync(file, { bigint: true });
      const bytes = readRegularFileBytesIfPresent(file, Math.min(budget, 1024 * 1024), observation);
      if (!bytes || (prior && !prior.bytes.equals(bytes))) return undefined;
      budget -= bytes.length;
      workspaceFiles.set(path, { bytes, observation });
      return scannerObject(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      return undefined;
    }
  };
  const matches = (path: string, name: string | undefined, version: string) => {
    if (!metadata.has(path)) metadata.set(path, read(path));
    const found = metadata.get(path);
    return scannerRecord(found) && found.name === name && found.version === version;
  };
  return { workspaceFiles, matches };
}

function modernPackageVerified(
  path: string,
  row: Record<string, unknown>,
  packages: Record<string, unknown>,
  match: ReturnType<typeof workspaceReader>["matches"],
): boolean {
  if (!relativePath(path)) return false;
  if (row.link === true) {
    const target = row.resolved;
    if (typeof target !== "string" || !relativePath(target) || !Object.hasOwn(packages, target))
      return false;
    const entry = packages[target];
    return versionedPackage(target, entry) && match(target, entry.name, entry.version);
  }
  return (
    versionedPackage(path, row) &&
    (installedName(path) !== undefined || match(path, row.name, row.version))
  );
}

function modernInventory(
  packages: unknown,
  match: ReturnType<typeof workspaceReader>["matches"],
): Inventory | undefined {
  if (!scannerRecord(packages) || !scannerRecord(packages[""])) return undefined;
  let unverified = 0;
  for (const [path, row] of Object.entries(packages)) {
    if (!scannerRecord(row)) return undefined;
    if (path && !modernPackageVerified(path, row, packages, match)) unverified++;
  }
  return { inventory: Object.keys(packages).length - 1, unverified };
}

export function readNpmAuditScope(
  root: string,
  expected?: NpmAuditScope,
): NpmAuditScope | ScannerGap {
  const file = npmAuditLockfile(root);
  if (!file) return { status: "missing", reason: "no npm lockfile to audit" };
  try {
    const path = join(root, file);
    const observation = expected?.observation ?? lstatSync(path, { bigint: true });
    const bytes = readRegularFileBytesIfPresent(path, undefined, observation);
    const data = bytes && scannerObject(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!data || !bytes)
      return { status: "malformed", reason: `${file} is missing or invalid JSON` };
    const { lockfileVersion, packages, dependencies } = data;
    if (lockfileVersion !== 1 && lockfileVersion !== 2 && lockfileVersion !== 3) {
      return { status: "unsupported", reason: `${file} uses an unsupported lockfile version` };
    }
    const reader = workspaceReader(root, expected);
    const counts =
      lockfileVersion === 1
        ? legacyInventory(dependencies)
        : modernInventory(packages, reader.matches);
    if (!counts) {
      return { status: "malformed", reason: `${file} has no complete package inventory` };
    }
    return { file, bytes, observation, workspaces: reader.workspaceFiles, ...counts };
  } catch {
    return { status: "malformed", reason: `${file} could not be read as a regular UTF-8 file` };
  }
}

function verifyAuditScope(
  root: string,
  scope: NpmAuditScope,
  reported: number | undefined,
): { verifiedLockfile: boolean; gap?: ScannerGap } {
  const current = readNpmAuditScope(root, scope);
  if ("status" in current || current.file !== scope.file || !scope.bytes.equals(current.bytes)) {
    return {
      verifiedLockfile: false,
      gap: { status: "partial", reason: `${scope.file} changed during the audit` },
    };
  }
  if (reported !== scope.inventory) {
    return {
      verifiedLockfile: false,
      gap: { status: "partial", reason: `npm audit inventory does not match ${scope.file}` },
    };
  }
  if (scope.unverified || current.unverified) {
    return {
      verifiedLockfile: true,
      gap: {
        status: "partial",
        reason: `${scope.file} has package identities that could not be verified`,
      },
    };
  }
  return { verifiedLockfile: true };
}

export function npmScopeGap(
  root: string,
  scope: NpmAuditScope,
  reported: number | undefined,
): ScannerGap | undefined {
  return verifyAuditScope(root, scope, reported).gap;
}

function npmLockRowName(path: string, row: unknown, legacyKey?: string): string | undefined {
  if (legacyKey !== undefined) {
    if (!scannerRecord(row) || !legacyPackageVerified(legacyKey, row)) return undefined;
    return legacyIdentity(legacyKey, row.version)?.name;
  }
  return relativePath(path) && versionedPackage(path, row)
    ? (row.name ?? installedName(path))
    : undefined;
}

function npmLockRows(scope: NpmAuditScope, workspacePositions: boolean) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(scope.bytes);
  const lock = scannerObject(text);
  const section = lock?.lockfileVersion === 1 ? "dependencies" : "packages";
  const entries = lock?.[section];
  if (!scannerRecord(entries)) return undefined;
  const positions = locateJsonPropertyLines(text, [section])?.get(section);
  if (!positions) return undefined;
  const rows = new Map<string, NpmAuditLockRow>();
  for (const [key, line] of positions) {
    if (!key) continue;
    const path = section === "dependencies" ? `node_modules/${key}` : key;
    if (!workspacePositions && installedName(path) === undefined) continue;
    const name = npmLockRowName(path, entries[key], section === "dependencies" ? key : undefined);
    if (name) rows.set(path, { name, line });
  }
  return rows;
}

/** Bind the delegate report's inventory to the selected lockfile in the requested directory. */
export async function runNpmAudit(root: string, timeout: number) {
  const scope = readNpmAuditScope(root);
  if ("status" in scope) return { report: readNpmAuditReport(""), gap: scope, findingSources: [] };
  const result = await execFileNoThrow("npm", npmAuditArgs("high"), { cwd: root, timeout });
  const report = readNpmAuditReport(result.stdout);
  const coverage = verifyAuditScope(root, scope, report.inventory);
  const reportGap = npmAuditGap(report, result, "high");
  const gap = reportGap ?? coverage.gap;
  const lockRows =
    !reportGap && coverage.verifiedLockfile && report.count > 0
      ? npmLockRows(scope, !coverage.gap)
      : undefined;
  const findingSources = npmFindingSources(
    report,
    coverage.verifiedLockfile ? scope.file : undefined,
    lockRows,
  );
  return { report, gap, findingSources };
}
