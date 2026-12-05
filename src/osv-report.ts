import {
  isOtherScannerFormat,
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";

/**
 * osv-scanner's return codes (docs/output.md, "Return Codes"). 127 is its general error: it exits
 * 127 whenever it logged an error, even after printing a complete report, so it is not a shell's
 * "command not found".
 */
export const OSV_EXITS = { findings: 1, noTarget: 128, generalError: 127 };

interface OsvPackageIdentity {
  name: string;
  version?: string;
  ecosystem?: string;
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
  unidentifiedSource?: true;
}

function packageIdentity(value: unknown): OsvPackageIdentity | undefined {
  if (!scannerRecord(value) || !reportText(value.name)) return undefined;
  const { name, version, ecosystem } = value;
  if (version !== undefined && typeof version !== "string") return undefined;
  if (ecosystem !== undefined && typeof ecosystem !== "string") return undefined;
  return { name, version, ecosystem };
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
  if (identity) report.inventory.push(identity);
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
  const report: OsvReport = { count: 0, packages: [], inventory: [], sources: [] };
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
    if (source) report.sources.push(source);
    else report.unidentifiedSource = true;
    for (const value of result.packages) readPackage(value, report, source);
  }
  return report;
}
