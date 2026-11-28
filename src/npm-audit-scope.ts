import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { join } from "node:path";
import { type AirGapRefusal, localAirGapRefusal } from "./airgap/local-posture.js";
import {
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerGap,
} from "./check-scanner-evidence.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";
import { locateJsonPathLines, locateJsonPropertyLines } from "./json-property-lines.js";
import {
  npmAuditIdentity,
  npmAuditInventoryDigest,
  npmAuditVersion,
  type NpmAuditIdentity,
} from "./npm-audit-identity.js";
import { prepareNpmAuditObservation, verifyNpmAuditObservation } from "./npm-audit-observation.js";
import {
  npmAuditArgs,
  npmAuditGap,
  npmFindingSources,
  readNpmAuditReport,
  type NpmAuditLockRow,
  type NpmAuditReport,
} from "./npm-audit-report.js";
import { entryExists, readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";

type Lockfile = "npm-shrinkwrap.json" | "package-lock.json";
type ObservedFile = {
  bytes: Buffer;
  observation: BigIntStats;
};
type Inventory = { inventory: number; unverified: number; inventoryDigest: string };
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
  return npmAuditVersion(version) !== undefined;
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

function verifiedLegacyIdentity(key: string, row: Record<string, unknown>) {
  const identity = legacyIdentity(key, row.version);
  if (!identity) return undefined;
  if (reportText(row.integrity) || row.from === `${key}@${identity.version}`) return identity;
  if (row.from !== undefined) return undefined;
  if (row.resolved === undefined) return identity;
  try {
    return matchingLegacyArchive(identity.name, identity.version, row.resolved)
      ? identity
      : undefined;
  } catch {
    return undefined;
  }
}

function legacyInventory(dependencies: unknown): Inventory | undefined {
  if (dependencies === undefined) return inventoryOf(0, []);
  if (!scannerRecord(dependencies)) return undefined;
  const pending = Object.entries(dependencies).map(
    ([key, value]) => [key, value, `node_modules/${key}`] as const,
  );
  const identities: NpmAuditIdentity[] = [];
  for (const [key, value, path] of pending) {
    if (!scannerRecord(value)) return undefined;
    const legacy = verifiedLegacyIdentity(key, value);
    const identity = npmAuditIdentity(path, legacy?.name, legacy?.version);
    if (identity) identities.push(identity);
    if (value.dependencies === undefined) continue;
    if (!scannerRecord(value.dependencies)) return undefined;
    for (const [name, dependency] of Object.entries(value.dependencies)) {
      pending.push([name, dependency, `${path}/node_modules/${name}`]);
    }
  }
  return inventoryOf(pending.length, identities);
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

function modernPackageIdentity(
  path: string,
  row: Record<string, unknown>,
  packages: Record<string, unknown>,
  match: ReturnType<typeof workspaceReader>["matches"],
): NpmAuditIdentity | undefined {
  if (!relativePath(path)) return undefined;
  if (row.link === true) {
    const target = row.resolved;
    if (typeof target !== "string" || !relativePath(target) || !Object.hasOwn(packages, target))
      return undefined;
    const entry = packages[target];
    if (versionedPackage(target, entry) && match(target, entry.name, entry.version)) {
      return npmAuditIdentity(path, entry.name, entry.version);
    }
    return undefined;
  }
  if (!versionedPackage(path, row)) return undefined;
  const name = installedName(path);
  if (!name && !match(path, row.name, row.version)) return undefined;
  return npmAuditIdentity(path, row.name ?? name, row.version);
}

function inventoryOf(inventory: number, identities: NpmAuditIdentity[]): Inventory {
  return {
    inventory,
    unverified: inventory - identities.length,
    inventoryDigest: npmAuditInventoryDigest(identities),
  };
}

function modernInventory(
  packages: unknown,
  match: ReturnType<typeof workspaceReader>["matches"],
): Inventory | undefined {
  if (!scannerRecord(packages) || !scannerRecord(packages[""])) return undefined;
  const identities: NpmAuditIdentity[] = [];
  for (const [path, row] of Object.entries(packages)) {
    if (!scannerRecord(row)) return undefined;
    if (!path) continue;
    const identity = modernPackageIdentity(path, row, packages, match);
    if (identity) identities.push(identity);
  }
  return inventoryOf(Object.keys(packages).length - 1, identities);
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

export function verifyNpmExecutionScope(
  root: string,
  scope: NpmAuditScope,
  reported: number | undefined,
  execution: ExecResult,
  nonce: string,
): { verifiedLockfile: boolean; verifiedInventory?: boolean; gap?: ScannerGap } {
  const local = verifyAuditScope(root, scope, reported);
  if (!local.verifiedLockfile || scope.inventory === 0) return local;
  const observation = verifyNpmAuditObservation(
    execution,
    nonce,
    join(root, scope.file),
    scope.inventoryDigest,
  );
  return {
    verifiedLockfile: observation.bound,
    verifiedInventory: observation.inventoryMatches,
    gap: local.gap ?? observation.gap,
  };
}

/** Convert a reported installed path to exact keys in the legacy dependency tree. */
function legacyLockPath(path: string): string[] | undefined {
  if (!relativePath(path)) return undefined;
  const segments = path.split("/");
  const properties: string[] = [];
  let index = 0;
  while (index < segments.length) {
    if (segments[index++] !== "node_modules") return undefined;
    const first = segments[index++];
    if (!first) return undefined;
    const name = first.startsWith("@") ? `${first}/${segments[index++] ?? ""}` : first;
    if (!packageName(name)) return undefined;
    properties.push("dependencies", name);
  }
  return properties;
}

function legacyLockRequest(lock: Record<string, unknown>, node: string) {
  const properties = legacyLockPath(node);
  const key = properties?.at(-1);
  if (!properties || !key) return undefined;
  let entry: unknown = lock;
  for (const field of properties) {
    if (!scannerRecord(entry) || !Object.hasOwn(entry, field)) return undefined;
    entry = entry[field];
  }
  if (!scannerRecord(entry)) return undefined;
  const identity = verifiedLegacyIdentity(key, entry);
  return identity ? { properties, name: identity.name } : undefined;
}

function legacyLockRows(
  text: string,
  lock: Record<string, unknown>,
  report: NpmAuditReport,
  verifiedInventory: boolean,
) {
  const requests = new Map<string, NonNullable<ReturnType<typeof legacyLockRequest>>>();
  for (const { nodes } of Object.values(report.vulnerabilities)) {
    for (const node of nodes ?? []) {
      if (requests.has(node)) continue;
      const request = legacyLockRequest(lock, node);
      // A nested position also needs evidence of the package inventory npm actually loaded.
      if (request && (verifiedInventory || request.properties.length === 2)) {
        requests.set(node, request);
      }
    }
  }
  if (requests.size === 0) return undefined;
  const candidates = [...requests];
  const lines = locateJsonPathLines(
    text,
    candidates.map(([, request]) => request.properties),
  );
  const rows = new Map<string, NpmAuditLockRow>();
  for (const [index, [node, { name }]] of candidates.entries()) {
    const line = lines?.[index];
    if (line !== undefined) rows.set(node, { name, line });
  }
  return rows;
}

function npmLockRows(
  scope: NpmAuditScope,
  report: NpmAuditReport,
  coverage: ReturnType<typeof verifyNpmExecutionScope>,
) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(scope.bytes);
  const lock = scannerObject(text);
  if (!lock) return undefined;
  if (lock.lockfileVersion === 1) {
    return legacyLockRows(text, lock, report, coverage.verifiedInventory === true);
  }
  const entries = lock.packages;
  if (!scannerRecord(entries)) return undefined;
  const positions = locateJsonPropertyLines(text, ["packages"])?.get("packages");
  if (!positions) return undefined;
  const rows = new Map<string, NpmAuditLockRow>();
  for (const [path, line] of positions) {
    const installed = installedName(path);
    if (!path || (coverage.gap && installed === undefined)) continue;
    const entry = entries[path];
    if (!relativePath(path) || !versionedPackage(path, entry)) continue;
    const name = entry.name ?? installed;
    if (name) rows.set(path, { name, line });
  }
  return rows;
}

/** Bind the delegate report's inventory to the selected lockfile in the requested directory. */
export async function runNpmAudit(root: string, timeout: number, inheritedRefusal?: AirGapRefusal) {
  const refusal = inheritedRefusal ?? localAirGapRefusal(root);
  if (refusal) {
    const gap: ScannerGap = { status: "unavailable", reason: refusal, didNotStart: true };
    return { report: readNpmAuditReport(""), gap, findingSources: [] };
  }
  const scope = readNpmAuditScope(root);
  if ("status" in scope) return { report: readNpmAuditReport(""), gap: scope, findingSources: [] };
  const { nonce, env } = prepareNpmAuditObservation();
  const result = await execFileNoThrow("npm", npmAuditArgs("high"), { cwd: root, timeout, env });
  const report = readNpmAuditReport(result.stdout);
  const coverage = verifyNpmExecutionScope(root, scope, report.inventory, result, nonce);
  const reportGap = npmAuditGap(report, result, "high");
  const gap = reportGap ?? coverage.gap;
  const lockRows =
    !reportGap && coverage.verifiedLockfile && report.count > 0
      ? npmLockRows(scope, report, coverage)
      : undefined;
  const findingSources = npmFindingSources(
    report,
    coverage.verifiedLockfile ? scope.file : undefined,
    lockRows,
  );
  return { report, gap, findingSources, lockfile: gap ? undefined : scope.file };
}
