import {
  isOtherScannerFormat,
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";

export const OSV_EXITS = { findings: 1, noTarget: 128 };

/** OSV can name local Go replacements without a version or registry identity. */
export function isGoLocalReplacementPath(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 1024 &&
    !/[\p{Cc}]/u.test(value) &&
    /^(?:\.{1,2}$|\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(value)
  );
}

export function isOsvLocalGoInventory(value: unknown): boolean {
  return (
    scannerRecord(value) &&
    value.ecosystem === "Go" &&
    value.version === "" &&
    (value.commit === undefined || value.commit === "") &&
    isGoLocalReplacementPath(value.name)
  );
}

export function isGitCommitHash(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i.test(value);
}

interface OsvPackageIdentity {
  name: string;
  version?: string;
  ecosystem?: string;
  reportedRevision?: true;
  commit?: string;
}

interface OsvSource {
  path: string;
  type: string;
}

export interface OsvPackage {
  package?: OsvPackageIdentity;
  source?: OsvSource;
  vulnerabilities: { id: string }[];
  groups: { max_severity?: string; ids?: string[] }[];
}

export interface OsvReport extends ScannerReport {
  packages: OsvPackage[];
  inventory: OsvPackageIdentity[];
  sources: OsvSource[];
  inventoryBySource: Map<OsvSource, OsvPackageIdentity[]>;
  unidentifiedSource?: true;
}

function packageIdentity(value: unknown): OsvPackageIdentity | undefined {
  if (!scannerRecord(value) || !reportText(value.name)) return undefined;
  const { name, version, ecosystem, commit } = value;
  if (version !== undefined && typeof version !== "string") return undefined;
  if (ecosystem !== undefined && typeof ecosystem !== "string") return undefined;
  const reportedRevision = commit !== undefined && commit !== "";
  return {
    name,
    version,
    ecosystem,
    ...(reportedRevision && { reportedRevision: true }),
    ...(isGitCommitHash(commit) && { commit }),
  };
}

function vulnerability(value: unknown): value is { id: string } {
  return scannerRecord(value) && reportText(value.id);
}

function group(value: unknown): value is OsvPackage["groups"][number] {
  return (
    scannerRecord(value) &&
    (value.max_severity === undefined || typeof value.max_severity === "string") &&
    (value.ids === undefined || (Array.isArray(value.ids) && value.ids.every(reportText)))
  );
}

export function readOsvSource(value: unknown): OsvSource | undefined {
  if (scannerRecord(value) && reportText(value.path) && reportText(value.type))
    return { path: value.path, type: value.type };
  return undefined;
}

function records<T>(
  value: unknown,
  valid: (item: unknown) => item is T,
): {
  items: T[];
  incomplete: boolean;
} {
  if (value === undefined) return { items: [], incomplete: false };
  if (!Array.isArray(value)) return { items: [], incomplete: true };
  const items = value.filter(valid);
  return { items, incomplete: items.length !== value.length };
}

function readPackage(value: unknown, report: OsvReport, source: OsvSource | undefined): void {
  if (!scannerRecord(value)) {
    report.gap = "partial";
    return;
  }
  const identity = packageIdentity(value.package);
  if (identity) {
    report.inventory.push(identity);
    if (source) report.inventoryBySource.get(source)?.push(identity);
  }
  const vulns = records(value.vulnerabilities, vulnerability);
  const groups = records(value.groups, group);
  if (!identity || vulns.incomplete || groups.incomplete) report.gap = "partial";
  if (vulns.items.length === 0) return;
  report.count += vulns.items.length;
  // Omit the scores when group data was dropped. The formatter treats such advisories as unscored.
  report.packages.push({
    package: identity,
    ...(source && { source }),
    vulnerabilities: vulns.items,
    groups: groups.incomplete ? [] : groups.items,
  });
}

export function readOsvReport(raw: string): OsvReport {
  const report: OsvReport = {
    count: 0,
    packages: [],
    inventory: [],
    sources: [],
    inventoryBySource: new Map(),
  };
  if (!raw.trim()) return { ...report, gap: "missing" };
  const doc = scannerObject(raw);
  if (!doc) return { ...report, gap: "malformed" };
  if (!Array.isArray(doc.results))
    return { ...report, gap: isOtherScannerFormat(doc) ? "unsupported" : "malformed" };
  for (const result of doc.results) {
    if (!scannerRecord(result) || !Array.isArray(result.packages)) {
      report.gap = "partial";
      continue;
    }
    const source = readOsvSource(result.source);
    if (source) {
      report.sources.push(source);
      report.inventoryBySource.set(source, []);
    } else report.unidentifiedSource = true;
    for (const value of result.packages) readPackage(value, report, source);
  }
  return report;
}
