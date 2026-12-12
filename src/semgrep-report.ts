import {
  isOtherScannerFormat,
  reportText,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import { parseJsonObject } from "./utils/json-object.js";
import { reportedPositionOrLabels } from "./reported-source-evidence.js";

const MAX_SEMGREP_REPORT_BYTES = 64 * 1024 * 1024;

interface SemgrepReport extends ScannerReport {
  blocking: boolean;
  scanned: number;
}

export function semgrepFindingLevel(
  value: unknown,
): "blocking" | "warning" | "ignored" | undefined {
  if (
    !scannerRecord(value) ||
    !reportText(value.check_id) ||
    !reportText(value.path) ||
    !scannerRecord(value.extra)
  )
    return undefined;
  switch (value.extra.severity) {
    case "ERROR":
    case "HIGH":
    case "CRITICAL":
      return "blocking";
    case "WARNING":
    case "MEDIUM":
      return "warning";
    case "INFO":
    case "LOW":
    case "INVENTORY":
    case "EXPERIMENT":
      return "ignored";
    default:
      return undefined;
  }
}

type SemgrepDocument = { coverage: SemgrepReport; document?: Record<string, unknown> };

export function readSemgrepReport(raw: string): SemgrepReport {
  return readSemgrepDocument(raw).coverage;
}

export function readSemgrepDocument(raw: string): SemgrepDocument {
  const report: SemgrepReport = { count: 0, blocking: false, scanned: 0 };
  if (!raw.trim()) return { coverage: { ...report, gap: "missing" } };
  const parsed = parseJsonObject(Buffer.from(raw), MAX_SEMGREP_REPORT_BYTES);
  if ("issues" in parsed)
    return { coverage: { ...report, gap: "malformed", note: parsed.issues[0].message } };
  const doc = parsed.value;
  if (!Array.isArray(doc.results))
    return {
      coverage: { ...report, gap: isOtherScannerFormat(doc) ? "unsupported" : "malformed" },
    };

  for (const entry of doc.results) addFinding(report, entry);
  return { coverage: assessCoverage(report, doc), document: doc };
}

export function semgrepSourceEvidence(file: unknown, start: unknown, pattern: unknown) {
  const line = start === undefined || scannerRecord(start) ? start?.line : null;
  return reportedPositionOrLabels(file, line, pattern);
}

function addFinding(report: SemgrepReport, entry: unknown): void {
  const level = semgrepFindingLevel(entry);
  if (level === undefined) report.gap = "partial";
  if (level === "ignored" || level === undefined || !scannerRecord(entry)) return;
  const extra = entry.extra as Record<string, unknown>;
  const severity =
    extra.severity === "CRITICAL" ? "critical" : level === "blocking" ? "high" : "medium";
  const evidence = semgrepSourceEvidence(entry.path, entry.start, entry.check_id);
  report.count++;
  if (level === "blocking") report.blocking = true;
  (report.findingSources ??= []).push({ severity, evidence });
}

function assessCoverage(report: SemgrepReport, doc: Record<string, unknown>): SemgrepReport {
  const scanned = scannerRecord(doc.paths) ? doc.paths.scanned : undefined;
  if (!Array.isArray(scanned) || !Array.isArray(doc.errors))
    return {
      ...report,
      gap: "malformed",
      note: "Semgrep report must include errors and paths.scanned arrays",
    };
  if (!scanned.every(reportText))
    return { ...report, gap: "partial", note: "Semgrep reported an invalid scanned path" };
  report.scanned = scanned.length;
  if (doc.errors.length > 0)
    return {
      ...report,
      gap: "partial",
      note: `Semgrep reported ${doc.errors.length} scan error(s)`,
    };
  if (doc.skipped_rules !== undefined) {
    if (!Array.isArray(doc.skipped_rules)) return { ...report, gap: "malformed" };
    if (doc.skipped_rules.length)
      return { ...report, gap: "partial", note: "Semgrep reported skipped rules" };
  }
  if (report.scanned === 0)
    return {
      ...report,
      gap: report.gap ?? (report.count > 0 ? "partial" : "missing"),
      note: "Semgrep reported no scanned files",
    };
  return report;
}
