import { scannerRecord, type ScannerEvidenceStatus } from "./check-scanner-evidence.js";
import { readFindingSources, type FindingSource } from "./reported-source-evidence.js";
import { isPrescanBuiltinCheckId } from "./security-prescan-check-ids.js";
import type { PrescanFinding, PrescanReport } from "./security-prescan.js";
import { parseJsonObject } from "./utils/json-object.js";

type Envelope = Pick<
  PrescanFinding,
  "timestamp" | "repo" | "category" | "severity" | "detail" | "builtinCheck"
> &
  Record<string, unknown>;
type FindingMetadata = Pick<
  PrescanFinding,
  "hasFindings" | "findingSources" | "expectedReportedFindingCount" | "evidenceStatus" | "didNotRun"
>;

const SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);
const STATUSES = new Set<ScannerEvidenceStatus>([
  "missing",
  "malformed",
  "partial",
  "unsupported",
  "unavailable",
  "stale",
  "complete",
  "complete-empty",
]);

function isEnvelope(value: unknown): value is Envelope {
  return (
    scannerRecord(value) &&
    typeof value.timestamp === "string" &&
    typeof value.repo === "string" &&
    typeof value.category === "string" &&
    typeof value.severity === "string" &&
    SEVERITIES.has(value.severity) &&
    typeof value.detail === "string" &&
    (!Object.hasOwn(value, "builtinCheck") || isPrescanBuiltinCheckId(value.builtinCheck))
  );
}

function count(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function readStatus(value: unknown): ScannerEvidenceStatus | undefined {
  return typeof value === "string" && STATUSES.has(value as ScannerEvidenceStatus)
    ? (value as ScannerEvidenceStatus)
    : undefined;
}

function usable({ evidence, archiveEvidence }: FindingSource): boolean {
  return evidence.status === "located" || !!archiveEvidence || !!evidence.reported?.length;
}

function contradictoryStatus(
  status: ScannerEvidenceStatus | undefined,
  hasFindings: boolean,
  sources: FindingSource[],
): boolean {
  if (status === "complete-empty") return hasFindings || sources.length > 0;
  return status === "complete" && sources.some(({ evidence }) => evidence.status === "invalid");
}

function invalidSourceClaims(row: Envelope, sources: FindingSource[], expected?: number): boolean {
  return (
    (row.hasFindings !== undefined && row.hasFindings !== true) ||
    (row.hasFindings === true && sources.length === 0) ||
    sources.some((source) => !usable(source)) ||
    (row.expectedReportedFindingCount !== undefined && expected !== sources.length)
  );
}

function savedCoverageStatus(
  status: ScannerEvidenceStatus | undefined,
  invalid: boolean,
): ScannerEvidenceStatus | undefined {
  return invalid && (status === "complete" || status === "complete-empty") ? "partial" : status;
}

function readMetadata(row: Envelope): { metadata: FindingMetadata; invalid: boolean } {
  const { sources, malformed } = readFindingSources(row.findingSources);
  const hasFindings = row.hasFindings === true;
  const expected = count(row.expectedReportedFindingCount);
  const status = readStatus(row.evidenceStatus);
  const invalid =
    malformed ||
    invalidSourceClaims(row, sources, expected) ||
    (row.didNotRun !== undefined && row.didNotRun !== true) ||
    (row.evidenceStatus !== undefined && status === undefined) ||
    contradictoryStatus(status, hasFindings, sources);
  const evidenceStatus = savedCoverageStatus(status, invalid);
  return {
    metadata: {
      ...(hasFindings && { hasFindings: true }),
      ...((sources.length || Array.isArray(row.findingSources)) && { findingSources: sources }),
      ...(expected !== undefined && { expectedReportedFindingCount: expected }),
      ...(evidenceStatus && { evidenceStatus }),
      ...(row.didNotRun === true && { didNotRun: true }),
    },
    invalid,
  };
}

function readRow(value: Envelope) {
  const { timestamp, repo, category, severity, detail, builtinCheck, remediation } = value;
  const { metadata, invalid } = readMetadata(value);
  const row: PrescanFinding = {
    timestamp,
    repo,
    category,
    severity,
    detail,
    ...(typeof remediation === "string" && { remediation }),
    ...(builtinCheck && { builtinCheck }),
    ...metadata,
  };
  return { row, invalid };
}

/** Retain readable findings while rejecting malformed saved source claims. */
export function readSavedPrescanFindings(
  bytes: Buffer,
): Pick<PrescanReport, "findings" | "readGap"> {
  const findings: PrescanFinding[] = [];
  let invalid = false;
  for (let start = 0; start < bytes.length;) {
    const newline = bytes.indexOf(10, start);
    const end = newline === -1 ? bytes.length : newline;
    const line = bytes.subarray(start, end);
    start = end + 1;
    if (line.every((byte) => byte === 9 || byte === 13 || byte === 32)) continue;
    const parsed = parseJsonObject(line, bytes.length);
    if (!("value" in parsed) || !isEnvelope(parsed.value)) {
      invalid = true;
      continue;
    }
    const result = readRow(parsed.value);
    findings.push(result.row);
    invalid ||= result.invalid;
  }
  const readGap = invalid ? (findings.length ? "partial" : "malformed") : undefined;
  return { findings, ...(readGap && { readGap }) };
}
