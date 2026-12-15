import { lstatSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import {
  isOtherScannerFormat,
  reportText,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import { parseJsonObject } from "./utils/json-object.js";
import {
  reportedFindingLabels,
  reportedPositionOrLabels,
  validatedFindingFile,
} from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_SEMGREP_REPORT_BYTES = 64 * 1024 * 1024;
const MAX_SOURCE_FILE_BYTES = 8 * 1024 * 1024;
const MAX_SOURCE_READ_BYTES = 64 * 1024 * 1024;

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

type SemgrepDocument = {
  coverage: SemgrepReport;
  document?: Record<string, unknown>;
  scope?: VerifiedScope;
};

export function readSemgrepReport(raw: string, root?: string): SemgrepReport {
  return readSemgrepDocument(raw, root).coverage;
}

export function readSemgrepDocument(raw: string, root?: string): SemgrepDocument {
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

  const scope = root === undefined ? undefined : verifyScannedPaths(root, doc);
  for (const entry of doc.results) addFinding(report, entry, scope);
  const coverage = assessCoverage(report, doc);
  return {
    coverage: scope ? scopedCoverage(coverage, scope, doc.results) : coverage,
    document: doc,
    scope,
  };
}

function semgrepSourceEvidence(file: unknown, start: unknown, pattern: unknown) {
  const line = start === undefined || scannerRecord(start) ? start?.line : null;
  return reportedPositionOrLabels(file, line, pattern);
}

export function semgrepPathKey(path: string): string {
  return path.replaceAll("\\", "/").replace(/^(?:\.\/)+/, "");
}

type VerifiedScope = {
  matched: Map<string, string>;
  paths: Set<string | undefined>;
  root?: string;
  physicalLines: Map<string, number | null>;
  remainingBytes: number;
};

function scopePathKey(value: unknown): string | undefined {
  const name = validatedFindingFile(value);
  // A backslash is a literal character on POSIX. Do not verify it as a different slash-path file.
  return name === undefined || (sep === "/" && name.includes("\\"))
    ? undefined
    : semgrepPathKey(name);
}

function hasParentSegment(name: string): boolean {
  return name.split("/").includes("..");
}

function containsPath(root: string, file: string): boolean {
  const local = relative(root, file);
  return local !== ".." && !local.startsWith(".." + sep) && !isAbsolute(local);
}

function projectFile(cwd: string, root: string, name: string): string | undefined {
  const scheme = /^[a-z][a-z\d+.-]*:/i.test(name);
  const nativeDrivePath = sep === "\\" && /^[a-z]:\//i.test(name);
  const device = /^\/\/[?.]\//.test(name);
  if (hasParentSegment(name) || device || (scheme && !nativeDrivePath)) return undefined;
  try {
    const target = resolve(root, name);
    if (!containsPath(cwd, target) && !containsPath(root, target)) return undefined;
    const file = realpathSync(target);
    if (!containsPath(root, file) || !statSync(file).isFile()) return undefined;
    return relative(root, file).split(sep).join("/");
  } catch {
    return undefined;
  }
}

function scannedPaths(doc: Record<string, unknown>): unknown {
  return scannerRecord(doc.paths) ? doc.paths.scanned : undefined;
}

function verifyScannedPaths(cwd: string, doc: Record<string, unknown>): VerifiedScope {
  const matched = new Map<string, string>();
  const scanned = scannedPaths(doc);
  const paths = new Set(Array.isArray(scanned) ? scanned.map(scopePathKey) : []);
  const lexical = resolve(cwd);
  const result: VerifiedScope = {
    matched,
    paths,
    physicalLines: new Map(),
    remainingBytes: MAX_SOURCE_READ_BYTES,
  };
  let root: string;
  try {
    root = realpathSync(lexical);
  } catch {
    return result;
  }
  for (const name of paths) {
    if (name === undefined) continue;
    const file = projectFile(lexical, root, name);
    if (file !== undefined) matched.set(name, file);
  }
  return { ...result, root };
}

function findingInScope(entry: unknown, scope: VerifiedScope): boolean {
  return scannerRecord(entry) && scopedFindingEvidence(entry, scope).status === "located";
}

function scopedCoverage(
  report: SemgrepReport,
  scope: VerifiedScope,
  entries: unknown[],
): SemgrepReport {
  const counted = { ...report, scanned: new Set(scope.matched.values()).size };
  if (counted.gap) return counted;
  if (
    scope.matched.size !== scope.paths.size ||
    !entries.every((entry) => findingInScope(entry, scope))
  ) {
    return {
      ...counted,
      gap: "partial",
      note: "Semgrep reported an unverified source path or position",
    };
  }
  return counted;
}

/** Semgrep counts LF bytes and the remaining unterminated line. */
function physicalLineCount(bytes: Buffer): number {
  let count = bytes.length > 0 && bytes.at(-1) !== 10 ? 1 : 0;
  for (let index = 0; index < bytes.length; index++) {
    if (bytes[index] === 10) count++;
  }
  return count;
}

function observePhysicalLines(scope: VerifiedScope, file: string): number | null {
  if (!scope.root) return null;
  const path = resolve(scope.root, file);
  try {
    if (relative(path, realpathSync(path))) return null;
    const observed = lstatSync(path, { bigint: true });
    const limit = Math.min(MAX_SOURCE_FILE_BYTES, scope.remainingBytes - 1);
    if (!observed.isFile() || observed.size > BigInt(limit)) return null;
    // Reserve the byte used to check end of file even if the bounded read fails.
    scope.remainingBytes -= Number(observed.size) + 1;
    const bytes = readRegularFileBytesIfPresent(path, Number(observed.size), observed);
    if (!bytes || relative(path, realpathSync(path))) return null;
    return physicalLineCount(bytes);
  } catch {
    return null;
  }
}

function physicalLines(scope: VerifiedScope, file: string): number {
  if (!scope.physicalLines.has(file))
    scope.physicalLines.set(file, observePhysicalLines(scope, file));
  return scope.physicalLines.get(file) ?? 0;
}

function scopedFindingEvidence(entry: Record<string, unknown>, scope?: VerifiedScope) {
  if (!scope) return semgrepSourceEvidence(entry.path, entry.start, entry.check_id);
  const key = scopePathKey(entry.path);
  const file = key === undefined ? undefined : scope.matched.get(key);
  if (file === undefined) return unverifiedSource(key, entry.check_id);
  const source = semgrepSourceEvidence(file, entry.start, entry.check_id);
  return source.status === "located" && source.locations[0].line > physicalLines(scope, file)
    ? unverifiedSource(file, entry.check_id)
    : source;
}

function unverifiedSource(key: string | undefined, rule: unknown) {
  const safeLabel = key && !/^(?:[a-z][a-z\d+.-]*:|\/)/i.test(key) && !hasParentSegment(key);
  return {
    ...reportedFindingLabels(safeLabel ? key : undefined, rule),
    status: "invalid" as const,
  };
}

/** A paired occurrence can use a reported position only within the native scanned inventory. */
export function semgrepPairedSource(
  { scope }: SemgrepDocument,
  file: string,
  start: unknown,
  id: string,
) {
  return scope
    ? scopedFindingEvidence({ path: file, start, check_id: id }, scope)
    : unverifiedSource(scopePathKey(file), id);
}

function addFinding(report: SemgrepReport, entry: unknown, scope?: VerifiedScope): void {
  const level = semgrepFindingLevel(entry);
  if (level === undefined) report.gap = "partial";
  if (level === "ignored" || level === undefined || !scannerRecord(entry)) return;
  const extra = entry.extra as Record<string, unknown>;
  const severity =
    extra.severity === "CRITICAL" ? "critical" : level === "blocking" ? "high" : "medium";
  report.count++;
  if (level === "blocking") report.blocking = true;
  (report.findingSources ??= []).push({
    severity,
    evidence: scopedFindingEvidence(entry, scope),
  });
}

function assessCoverage(report: SemgrepReport, doc: Record<string, unknown>): SemgrepReport {
  const scanned = scannedPaths(doc);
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
