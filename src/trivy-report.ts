import { isAbsolute, parse, posix, relative } from "node:path";
import { isDockerfileName } from "./check-iac-detect.js";
import {
  isOtherScannerFormat,
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import {
  collectSourceEvidence,
  mergeSourceEvidence,
  reportedFindingLabels,
  reportedSourcePosition,
  validatedFindingLabel,
  validatedGitFindingFile,
  type FindingSource,
  type SourceEvidence,
} from "./reported-source-evidence.js";
import { npmLockfileLabel } from "./scan-npm-lock-sources.js";
import {
  confirmTrivyNpmLine,
  trivyNpmFindingClaim,
  trivyNpmInventoryLines,
  type NpmLineLookup,
} from "./trivy-npm-source.js";

type ResultKind = "vulnerability" | "configuration" | "maven" | "gradle";
type TargetScope = "required" | "supplemental" | "other";

const SEVERITIES = new Set(["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const CONFIG_STATES = new Set(["FAIL", "PASS", "EXCEPTION"]);
const PACKAGE_CLASSES = new Set(["os-pkgs", "lang-pkgs"]);
const JVM_TYPES = new Set(["pom", "gradle", "jar"]);

export const TRIVY_SOURCE_MISMATCH = "Trivy native report does not identify the requested source";

/**
 * Trivy 0.76 calls a local git root a repository and a plain directory a filesystem.
 * A reported remote repository is outside the local scan.
 */
export function isLocalTrivyArtifact(type: unknown, name: unknown): boolean {
  if (type === "filesystem") return true;
  return type === "repository" && typeof name === "string" && !name.includes("://");
}

export function matchesTrivyLocalTarget(name: unknown, expected: string): boolean {
  if (!reportText(name) || !isAbsolute(name) || !isAbsolute(expected)) return false;
  // Windows also calls a drive-relative root such as \folder absolute.
  if (process.platform === "win32" && parse(name).root.length === 1) return false;
  return relative(expected, name) === "";
}

function classifyRecord(value: Record<string, unknown>, kind: ResultKind): number | undefined {
  if (typeof value.Severity !== "string" || !SEVERITIES.has(value.Severity)) return undefined;
  const high = value.Severity === "HIGH" || value.Severity === "CRITICAL";
  if (kind !== "configuration") return reportText(value.VulnerabilityID) ? Number(high) : undefined;
  if (!reportText(value.ID) || typeof value.Status !== "string" || !CONFIG_STATES.has(value.Status))
    return undefined;
  return Number(high && value.Status === "FAIL");
}

function jvmMode(kind: ResultKind): boolean {
  return kind === "maven" || kind === "gradle";
}

function targetScope(row: Record<string, unknown>, kind: ResultKind): TargetScope | undefined {
  if (!reportText(row.Class)) return undefined;
  if (kind === "configuration") return row.Class === "config" ? "required" : "other";
  if (!jvmMode(kind)) return PACKAGE_CLASSES.has(row.Class) ? "required" : "other";
  if (row.Class !== "lang-pkgs") return "other";
  if (!reportText(row.Type)) return undefined;
  const requiredType = kind === "maven" ? "pom" : "gradle";
  if (row.Type === requiredType) return "required";
  return JVM_TYPES.has(row.Type) ? "supplemental" : "other";
}

function labeledPosition(file: unknown, line: unknown, id: unknown): SourceEvidence {
  const position = reportedSourcePosition(file, line, id);
  return position.status === "located"
    ? position
    : mergeSourceEvidence(position, reportedFindingLabels(file, id));
}

function configurationEvidence(
  record: Record<string, unknown>,
  result: Record<string, unknown>,
): SourceEvidence {
  if (!reportText(result.Target) || (result.Type === "terraform" && !result.Target.endsWith(".tf")))
    return reportedFindingLabels(undefined, record.ID);
  const cause = record.CauseMetadata;
  const line = scannerRecord(cause) ? cause.StartLine : cause;
  return labeledPosition(result.Target, line, record.ID);
}

type PackageLine = number | null | undefined;
type NpmLineWitness =
  { lookup: NpmLineLookup; inventory: ReturnType<typeof trivyNpmInventoryLines> } | "unverified";

function packageKey(name: unknown, version: unknown, id?: unknown): string | undefined {
  if (!reportText(name) || !reportText(version) || (id !== undefined && !reportText(id)))
    return undefined;
  return JSON.stringify([name, version, id]);
}

function packageLine(locations: unknown): PackageLine {
  if (locations === undefined) return undefined;
  if (!Array.isArray(locations)) return null;
  for (const location of locations) {
    if (!scannerRecord(location)) continue;
    const line = location.StartLine;
    if (typeof line === "number" && Number.isSafeInteger(line) && line > 0) return line;
  }
  return locations.length > 0 ? null : undefined;
}

function packagePositions(result: Record<string, unknown>): Map<string, PackageLine> {
  const positions = new Map<string, PackageLine>();
  if (result.Class !== "lang-pkgs" || !Array.isArray(result.Packages)) return positions;
  for (const pkg of result.Packages) {
    if (!scannerRecord(pkg)) continue;
    const line =
      pkg.FilePath === undefined || pkg.FilePath === result.Target
        ? packageLine(pkg.Locations)
        : undefined;
    const keys = [packageKey(pkg.Name, pkg.Version)];
    if (reportText(pkg.ID)) keys.push(packageKey(pkg.Name, pkg.Version, pkg.ID));
    for (const key of keys) {
      if (key === undefined) continue;
      // A duplicate can leave no unique row. A malformed position stays invalid.
      if (positions.get(key) === null || line === null) positions.set(key, null);
      else positions.set(key, positions.has(key) ? undefined : line);
    }
  }
  return positions;
}

function scopedNpmWitness(
  result: Record<string, unknown>,
  lookup: NpmLineLookup | undefined,
): NpmLineWitness | undefined {
  if (result.Class !== "lang-pkgs" || result.Type !== "npm") return undefined;
  if (!reportText(result.Target)) return undefined;
  const name = posix.basename(result.Target.replace(/^[a-z]:/iu, "").replaceAll("\\", "/"));
  if (name !== "package-lock.json" && name !== "npm-shrinkwrap.json") return undefined;
  if (!lookup || !npmLockfileLabel(result.Target)) return "unverified";
  return { lookup, inventory: trivyNpmInventoryLines(result) };
}

function scopedNpmEvidence(
  record: Record<string, unknown>,
  result: Record<string, unknown>,
  file: unknown,
  evidence: SourceEvidence,
  witness: NpmLineWitness,
): SourceEvidence {
  const label = npmLockfileLabel(file) ?? validatedGitFindingFile(file);
  if (witness !== "unverified" && label && evidence.status === "located") {
    const claim = trivyNpmFindingClaim(record, result, witness.inventory);
    if (confirmTrivyNpmLine(claim, witness.lookup) === evidence.locations[0].line) return evidence;
  }
  const labels = reportedFindingLabels(label, record.VulnerabilityID);
  return evidence.status === "invalid" ? { ...labels, status: "invalid" } : labels;
}

function vulnerabilitySource(
  record: Record<string, unknown>,
  result: Record<string, unknown>,
  severity: "critical" | "high",
  positions: Map<string, PackageLine>,
  npmWitness: NpmLineWitness | undefined,
): FindingSource {
  const ecosystem = validatedFindingLabel(result.Type);
  const name = validatedFindingLabel(record.PkgName);
  const version = validatedFindingLabel(record.InstalledVersion);
  const file = record.PkgPath ?? (result.Class === "lang-pkgs" ? result.Target : undefined);
  const key = packageKey(name, version, record.PkgID);
  // The package inventory supplies positions in this result's target file.
  const line = key && file === result.Target ? positions.get(key) : undefined;
  const evidence = labeledPosition(file, line, record.VulnerabilityID);
  return {
    severity,
    ...(ecosystem && name && { package: { ecosystem, name, ...(version && { version }) } }),
    evidence: npmWitness ? scopedNpmEvidence(record, result, file, evidence, npmWitness) : evidence,
  };
}

function readRecords(
  records: unknown,
  result: Record<string, unknown>,
  kind: ResultKind,
  report: ScannerReport,
  npmLineLookup: NpmLineLookup | undefined,
): void {
  if (records === undefined) return;
  if (!Array.isArray(records)) {
    report.gap = "partial";
    return;
  }
  const positions = packagePositions(result);
  const npmWitness = scopedNpmWitness(result, npmLineLookup);
  for (const record of records) {
    if (!scannerRecord(record)) {
      report.gap = "partial";
      continue;
    }
    const count = classifyRecord(record, kind);
    if (count === undefined) {
      report.gap = "partial";
    } else if (count > 0) {
      report.count += count;
      const severity = record.Severity === "CRITICAL" ? "critical" : "high";
      (report.findingSources ??= []).push(
        kind === "configuration"
          ? { severity, evidence: configurationEvidence(record, result) }
          : vulnerabilitySource(record, result, severity, positions, npmWitness),
      );
    }
  }
}

function checkConfigurationSummary(row: Record<string, unknown>, report: ScannerReport): void {
  const summary = row.MisconfSummary;
  if (summary === undefined) return;
  if (!scannerRecord(summary)) {
    report.gap = "partial";
    return;
  }
  const listed = Array.isArray(row.Misconfigurations) ? row.Misconfigurations : [];
  const failures = listed.filter((entry) => scannerRecord(entry) && entry.Status === "FAIL").length;
  const declared = summary.Failures === undefined ? 0 : summary.Failures;
  if (declared !== failures) report.gap = "partial";
}

function readResult(
  value: unknown,
  kind: ResultKind,
  report: ScannerReport,
  npmLineLookup: NpmLineLookup | undefined,
): boolean {
  if (!scannerRecord(value)) {
    report.gap = "partial";
    return false;
  }
  const scope = targetScope(value, kind);
  if (scope === "other") return false;
  const valid = scope !== undefined && reportText(value.Target) && reportText(value.Type);
  if (!valid) report.gap = "partial";
  if (scope !== undefined || !jvmMode(kind)) {
    const records = kind === "configuration" ? value.Misconfigurations : value.Vulnerabilities;
    readRecords(records, value, kind, report, npmLineLookup);
    if (kind === "configuration") checkConfigurationSummary(value, report);
  }
  return valid && scope === "required";
}

export function trivyConfigKey(type: string, rawPath: string): string {
  const path = posix.normalize(rawPath.replaceAll("\\", "/"));
  const format = type === "docker-compose" ? "compose" : type;
  const target = format === "terraform" && path.endsWith(".tf") ? posix.dirname(path) : path;
  return `${format}:${target}`;
}

export function expectedTrivyConfigKey(path: string): string {
  const name = posix.basename(path);
  if (name.endsWith(".tf")) return trivyConfigKey("terraform", path);
  return trivyConfigKey(isDockerfileName(name) ? "dockerfile" : "compose", path);
}

function applyConfigCoverage(
  report: ScannerReport,
  expectedPaths: readonly string[],
  covered: Set<string>,
): void {
  const expected = new Set(expectedPaths.map(expectedTrivyConfigKey));
  const missing = [...expected].filter((target) => !covered.has(target));
  if (missing.length === 0) return;
  const seen = expected.size - missing.length;
  report.gap ??= seen > 0 || report.count > 0 ? "partial" : "missing";
  report.note = `Trivy reported ${seen} of ${expected.size} expected configuration target(s)`;
}

function readTargets(
  results: unknown[],
  kind: ResultKind,
  expectedPaths: readonly string[],
  npmLineLookup: NpmLineLookup | undefined,
): ScannerReport {
  const report: ScannerReport = { count: 0 };
  const targets = new Set<string>();
  let covered = false;
  for (const row of results) {
    if (!readResult(row, kind, report, npmLineLookup)) continue;
    covered = true;
    if (
      kind === "configuration" &&
      scannerRecord(row) &&
      reportText(row.Type) &&
      reportText(row.Target)
    )
      targets.add(trivyConfigKey(row.Type, row.Target));
  }
  if (expectedPaths.length > 0) applyConfigCoverage(report, expectedPaths, targets);
  if (!report.gap && !covered) report.gap = report.count > 0 ? "partial" : "missing";
  return report;
}

function unboundTrivyReport(report: ScannerReport, gap: "partial" | "unsupported"): ScannerReport {
  for (const source of report.findingSources ?? []) {
    const { evidence } = source;
    if (evidence.status !== "located") continue;
    source.evidence = collectSourceEvidence([
      { status: "missing", reported: evidence.reported },
      ...evidence.locations.map(({ file, pattern }) => reportedFindingLabels(file, pattern)),
    ]);
  }
  return { ...report, gap, note: TRIVY_SOURCE_MISMATCH };
}

function readArtifactReport(
  doc: Record<string, unknown>,
  kind: ResultKind,
  expectedTarget: string,
  expectedPaths: readonly string[],
  npmLineLookup: NpmLineLookup | undefined,
): ScannerReport {
  const local = isLocalTrivyArtifact(doc.ArtifactType, doc.ArtifactName);
  if (!local && doc.ArtifactType !== "repository") return { count: 0, gap: "unsupported" };
  if (doc.Results !== undefined && !Array.isArray(doc.Results))
    return { count: 0, gap: local ? "malformed" : "unsupported" };
  const bound = local && matchesTrivyLocalTarget(doc.ArtifactName, expectedTarget);
  const report = doc.Results
    ? readTargets(doc.Results, kind, expectedPaths, bound ? npmLineLookup : undefined)
    : { count: 0, gap: "missing" as const };
  return bound ? report : unboundTrivyReport(report, local ? "partial" : "unsupported");
}

export function readTrivyReport(
  raw: string,
  kind: ResultKind,
  expectedTarget: string,
  expectedPaths: readonly string[] = [],
  npmLineLookup?: NpmLineLookup,
): ScannerReport {
  if (!raw.trim()) return { count: 0, gap: "missing" };
  const doc = scannerObject(raw);
  if (!doc) return { count: 0, gap: "malformed" };
  if (!Number.isSafeInteger(doc.SchemaVersion))
    return { count: 0, gap: isOtherScannerFormat(doc) ? "unsupported" : "malformed" };
  if (doc.SchemaVersion !== 2) return { count: 0, gap: "unsupported" };
  if (!reportText(doc.ArtifactType) || !reportText(doc.ArtifactName))
    return { count: 0, gap: "malformed" };
  return readArtifactReport(doc, kind, expectedTarget, expectedPaths, npmLineLookup);
}
