import { posix } from "node:path";
import { isDockerfileName } from "./check-iac-detect.js";
import {
  isOtherScannerFormat,
  reportText,
  scannerObject,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import { reportedSourcePosition, type FindingSource } from "./reported-source-evidence.js";

type ResultKind = "vulnerability" | "configuration" | "maven" | "gradle";
type TargetScope = "required" | "supplemental" | "other";

const SEVERITIES = new Set(["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);
const CONFIG_STATES = new Set(["FAIL", "PASS", "EXCEPTION"]);
const PACKAGE_CLASSES = new Set(["os-pkgs", "lang-pkgs"]);
const JVM_TYPES = new Set(["pom", "gradle", "jar"]);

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

function configSourceFile(
  result: Record<string, unknown>,
  expectedFiles: ReadonlySet<string>,
): string | undefined {
  if (!reportText(result.Target) || !reportText(result.Type)) return undefined;
  const target = result.Target.replaceAll("\\", "/");
  if (posix.isAbsolute(target) || /^[a-z]:/i.test(target) || target.split("/").includes(".."))
    return undefined;
  const file = posix.normalize(target);
  if (file === "." || file.endsWith("/")) return undefined;
  if (result.Type === "terraform" && !file.endsWith(".tf")) return undefined;
  return expectedFiles.size === 0 || expectedFiles.has(file) ? file : undefined;
}

function trivySource(record: Record<string, unknown>, file: string | undefined): FindingSource {
  const severity = record.Severity === "CRITICAL" ? "critical" : "high";
  const cause = record.CauseMetadata;
  if (file === undefined || cause === undefined)
    return { severity, evidence: { status: "missing" } };
  if (!scannerRecord(cause)) return { severity, evidence: { status: "invalid" } };
  return { severity, evidence: reportedSourcePosition(file, cause.StartLine, record.ID) };
}

function readRecords(
  records: unknown,
  kind: ResultKind,
  report: ScannerReport,
  sourceFile: string | undefined,
): void {
  if (records === undefined) return;
  if (!Array.isArray(records)) {
    report.gap = "partial";
    return;
  }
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
      (report.findingSources ??= []).push(trivySource(record, sourceFile));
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
  expectedFiles: ReadonlySet<string>,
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
    const sourceFile =
      kind === "configuration" ? configSourceFile(value, expectedFiles) : undefined;
    readRecords(records, kind, report, sourceFile);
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
): ScannerReport {
  const report: ScannerReport = { count: 0 };
  const targets = new Set<string>();
  const expectedFiles = new Set(
    expectedPaths.map((path) => posix.normalize(path.replaceAll("\\", "/"))),
  );
  let covered = false;
  for (const row of results) {
    if (!readResult(row, kind, report, expectedFiles)) continue;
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

/**
 * Trivy names a scan of a local directory "filesystem", or "repository" when that directory is
 * a git root (Trivy 0.76 reads the git metadata; a worktree, whose `.git` is a file, still reads
 * "filesystem"). A repository scan of a remote URL has the URL as its name, so it is not the
 * local tree. Every other type (container_image, vm, cyclonedx, spdx, aws_account) is not a scan
 * of the local files.
 */
export function isLocalTrivyArtifact(type: unknown, name: unknown): boolean {
  if (type === "filesystem") return true;
  return type === "repository" && typeof name === "string" && !name.includes("://");
}

export function readTrivyReport(
  raw: string,
  kind: ResultKind,
  expectedPaths: readonly string[] = [],
): ScannerReport {
  if (!raw.trim()) return { count: 0, gap: "missing" };
  const doc = scannerObject(raw);
  if (!doc) return { count: 0, gap: "malformed" };
  if (!Number.isSafeInteger(doc.SchemaVersion))
    return { count: 0, gap: isOtherScannerFormat(doc) ? "unsupported" : "malformed" };
  if (doc.SchemaVersion !== 2) return { count: 0, gap: "unsupported" };
  if (!reportText(doc.ArtifactType) || !reportText(doc.ArtifactName))
    return { count: 0, gap: "malformed" };
  if (!isLocalTrivyArtifact(doc.ArtifactType, doc.ArtifactName))
    return { count: 0, gap: "unsupported" };
  if (doc.Results === undefined) return { count: 0, gap: "missing" };
  if (!Array.isArray(doc.Results)) return { count: 0, gap: "malformed" };
  return readTargets(doc.Results, kind, expectedPaths);
}
