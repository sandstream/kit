import { ingestStrict, type IngestGap, type IngestOutcome } from "./adapters/ingest.js";
import type { SecurityCheckResult } from "./check-security.js";
import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedSourcePosition,
} from "./reported-source-evidence.js";
import { abortedRun } from "./scan-abort.js";
import { exitGateFinding, readSocketPolicy } from "./scan-exit-gate.js";
import { bindOsvProjectNpmLine, type OsvProjectNpmLines } from "./scan-osv-project-npm-coverage.js";
import { bindOsvSbomLine, type OsvSbomLines } from "./scan-osv-sbom-lines.js";
import type { ScannerDef, ScannerRun } from "./scanners.js";
import type { SemgrepReportedMark } from "./semgrep-reported-marks.js";
import { redactSecrets } from "./utils/redactSecrets.js";

export type ScannerProcess = {
  ok: boolean;
  stdout: string;
  stderr?: string;
  exitCode?: number;
  truncated?: boolean;
  timedOut?: boolean;
  noNumericExitStatus?: true;
  didNotStart?: true;
  evidence?: ScannerEvidence;
  reportedMarks?: SemgrepReportedMark[];
};

export type InventoryFinding = {
  name: string;
  version: string;
  packageName: string;
  sourceFiles: string[];
  sourcePositions?: { file: string; line: number }[];
};

export type ScannerEvidence =
  | {
      status: "complete";
      packageCount?: number;
      checkCount?: number;
      fileCount?: number;
      targetFiles?: string[];
      imageId?: string;
      requiredFindings?: InventoryFinding[];
      osvProjectNpmLines?: OsvProjectNpmLines;
      osvSbomLines?: OsvSbomLines;
    }
  | { status: "not-applicable"; reason: string }
  | {
      status: "partial";
      reportGap: IngestGap;
      reason: string;
      osvSbomLines?: OsvSbomLines;
      osvProjectNpmLines?: OsvProjectNpmLines;
    };

type SettledScan = { run: ScannerRun; findings?: SecurityCheckResult[] };

const MAX_REASON = 160;
const FAILURE_LINE = new RegExp(
  "error|fatal|fail|cannot|unable|denied|not found|no package|invalid",
  "i",
);
const ANSI_SEQUENCE = new RegExp(String.fromCharCode(27) + "\\[[0-9;]*[A-Za-z]", "g");

/** Drop control characters except the newline, so a scanner cannot steer the terminal. */
function withoutControls(text: string): string {
  let out = "";
  for (const ch of text.replace(ANSI_SEQUENCE, "")) {
    const code = ch.charCodeAt(0);
    if (code === 10 || (code > 31 && code !== 127)) out += ch;
  }
  return out;
}

/**
 * One safe line from scanner stderr. Progress lines come first and the cause comes later, so the
 * line that names a failure wins, else the last line. Control characters are removed, credentials
 * redacted, and the length capped.
 */
function scannerReason(stderr: string | undefined): string | undefined {
  const lines = redactSecrets(withoutControls(stderr ?? ""))
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const line = lines.find((l) => FAILURE_LINE.test(l)) ?? lines[lines.length - 1];
  return line ? line.slice(0, MAX_REASON) : undefined;
}

function processProblem(
  scanner: ScannerDef,
  process: ScannerProcess,
  findings: SecurityCheckResult[] = [],
): ScannerRun | undefined {
  const stopped = abortedRun(scanner, process);
  if (stopped) return { ...stopped, findings: findings.length, reportGap: "partial" };
  if (
    !process.noNumericExitStatus &&
    (process.ok || (findings.length > 0 && isFindingExit(scanner, process)))
  )
    return undefined;
  return {
    id: scanner.id,
    status: "error",
    findings: findings.length,
    ...(findings.length > 0 ? { reportGap: "partial" as const } : {}),
    reason: scannerReason(process.stderr) ?? processFailureReason(process),
  };
}

function isFindingExit(scanner: ScannerDef, process: ScannerProcess): boolean {
  return (
    !process.noNumericExitStatus &&
    scanner.findingsExit !== undefined &&
    process.exitCode === scanner.findingsExit
  );
}

function processFailureReason(process: ScannerProcess): string {
  if (process.noNumericExitStatus || process.exitCode === undefined)
    return "scanner stopped without returning an exit code";
  return `scanner failed with exit code ${process.exitCode}`;
}

function settleExitGate(scanner: ScannerDef, process: ScannerProcess): SettledScan {
  const { verdict, reportedViolation, reportGap } = readSocketPolicy(process.stdout);
  const stopped = abortedRun(scanner, process);
  const finding =
    !process.ok || reportedViolation
      ? exitGateFinding(scanner, process, reportedViolation)
      : undefined;
  const findings = finding ? [finding] : [];
  if (!stopped && socketVerdictMatchesExit(process, verdict)) {
    return {
      run: {
        id: scanner.id,
        status: "partial",
        findings: findings.length,
        reportGap: "partial",
        reason: "Socket CI did not provide policy coverage evidence for this scan",
      },
      findings,
    };
  }
  const reason = finding?.detail ?? "scanner did not return a valid Socket policy verdict";
  return {
    run: {
      ...(stopped ?? { id: scanner.id, status: "error" }),
      findings: findings.length,
      reason: stopped?.reason ?? reason,
      reportGap: stopped ? "partial" : (reportGap ?? "partial"),
    },
    findings,
  };
}

function socketVerdictMatchesExit(process: ScannerProcess, verdict: boolean | undefined): boolean {
  if (process.noNumericExitStatus) return false;
  return process.ok ? verdict === true : process.exitCode === 1 && verdict === false;
}

/** Keep validated findings even when the delegate or its report has incomplete coverage. */
export function settleScanner(scanner: ScannerDef, process: ScannerProcess): SettledScan {
  const settled = settleScanResult(scanner, process);
  const marks = scanner.evidence === "semgrep" && process.reportedMarks;
  if (marks && marks.length > 0) settled.run.reportedMarks = marks;
  return settled;
}

function settleScanResult(scanner: ScannerDef, process: ScannerProcess): SettledScan {
  if (scanner.exitGate) return settleExitGate(scanner, process);
  const evidence = declaredEvidence(scanner, process);
  const incompleteOsvProject = scanner.evidence === "osv-project" && evidence?.status === "partial";
  const outcome = ingestStrict(scanner.format, process.stdout, incompleteOsvProject);
  const findings = outcome.ok ? outcome.findings : [];
  const problems = processProblem(scanner, process, findings);
  if (problems && (process.timedOut || process.truncated || process.noNumericExitStatus))
    return bindGrypeFindings(scanner, { run: problems, findings }, evidence);

  const noTarget = noTargetRun(scanner, process);
  if (noTarget) return { run: noTarget };

  const settled = settleReport(scanner.id, outcome, problems);
  const scoped = applyScannerEvidence(bindGrypeFindings(scanner, settled, evidence), evidence);
  return bindOsvFindings(scanner, scoped, evidence);
}

function bindOsvFindings(scanner: ScannerDef, settled: SettledScan, evidence?: ScannerEvidence) {
  if (!settled.findings || !evidence || evidence.status === "not-applicable") return settled;
  const { osvSbomLines } = evidence;
  const { status } = settled.run;
  if (
    scanner.evidence === "osv-sbom" &&
    osvSbomLines &&
    (status === "ran" || status === "partial")
  ) {
    const findings = settled.findings.map((finding) => bindOsvSbomLine(finding, osvSbomLines));
    return { ...settled, findings };
  }
  const { osvProjectNpmLines } = evidence;
  if (
    scanner.evidence === "osv-project" &&
    osvProjectNpmLines &&
    (status === "ran" || status === "partial")
  ) {
    const findings = settled.findings.map((finding) =>
      bindOsvProjectNpmLine(finding, osvProjectNpmLines),
    );
    return { ...settled, findings };
  }
  return settled;
}

function noTargetRun(scanner: ScannerDef, process: ScannerProcess): ScannerRun | undefined {
  if (process.stdout.trim() || scanner.noTargetExit === undefined) return undefined;
  if (process.exitCode !== scanner.noTargetExit) return undefined;
  const evidence = declaredEvidence(scanner, process);
  if (evidence?.status === "complete") return undefined;
  const base = { id: scanner.id, findings: 0 };
  if (evidence?.status === "partial")
    return { ...base, status: "partial", reportGap: evidence.reportGap, reason: evidence.reason };
  return {
    ...base,
    status: "not-applicable",
    noTarget: true,
    reason: scannerReason(process.stderr) ?? evidence?.reason,
  };
}

function declaredEvidence(
  scanner: ScannerDef,
  process: ScannerProcess,
): ScannerEvidence | undefined {
  if (process.evidence || !scanner.evidence) return process.evidence;
  return {
    status: "partial",
    reportGap: "missing",
    reason: "The scanner did not supply its required inventory",
  };
}

type ScopeEntry = Pick<InventoryFinding, "sourceFiles" | "sourcePositions"> & { index: number };

function grypeInventoryByIdentity(required: InventoryFinding[]): Map<string, ScopeEntry[]> {
  const identities = new Map<string, ScopeEntry[]>();
  for (const [index, entry] of required.entries()) {
    const key = JSON.stringify([entry.name, entry.packageName, entry.version]);
    const candidates = identities.get(key) ?? [];
    candidates.push({
      index,
      sourceFiles: entry.sourceFiles,
      sourcePositions: entry.sourcePositions,
    });
    identities.set(key, candidates);
  }
  return identities;
}

function grypeClaimedFiles(finding: SecurityCheckResult): string[] {
  const source = finding.sourceEvidence;
  const reported = source?.reported?.flatMap(({ file }) => (file ? [file] : [])) ?? [];
  const located = source?.status === "located" ? source.locations.map(({ file }) => file) : [];
  // Grype uses a slash-prefixed path inside the scanned directory.
  return [...new Set([...reported, ...located].map((file) => file.replace(/^\//, "")))];
}

function grypeSourceEvidence(
  files: string[],
  witnesses: ScopeEntry[],
  pattern: string | undefined,
) {
  const [first, ...rest] = witnesses;
  const exact = (first?.sourcePositions ?? []).filter(
    ({ file, line }) =>
      (files.length === 0 || files.includes(file)) &&
      rest.every((entry) =>
        entry.sourcePositions?.some((position) => position.file === file && position.line === line),
      ),
  );
  const positions = exact.map(({ file, line }) => reportedSourcePosition(file, line, pattern));
  const backed = new Set(
    positions.flatMap((source) =>
      source.status === "located" ? source.locations.map(({ file }) => file) : [],
    ),
  );
  const labels = files
    .filter((file) => !backed.has(file))
    .map((file) => reportedFindingLabels(file, pattern));
  if (files.length === 0 && backed.size === 0)
    labels.push(reportedFindingLabels(undefined, pattern));
  return collectSourceEvidence([...positions, ...labels]);
}

function projectGrypeFinding(
  finding: SecurityCheckResult,
  files: string[],
  witnesses: ScopeEntry[],
  summary: string | undefined,
): SecurityCheckResult {
  const { findingSources, ...item } = finding;
  const name = item.name.replace(/^grype: /, "");
  const pattern = name === item.name || name === "(rule)" ? undefined : name;
  if (findingSources?.length || witnesses.length === 0) {
    item.didNotRun = true;
    item.scanIncomplete = true;
  }
  const detail = summary
    ? [summary.trimEnd(), ...files.map((file) => `(${file})`)].join(" ")
    : item.detail;
  return { ...item, detail, sourceEvidence: grypeSourceEvidence(files, witnesses, pattern) };
}

function assignGrypeRow(
  row: number,
  choices: number[][],
  byRow: Map<number, number>,
  byInventory: Map<number, number>,
): void {
  const queue = [row];
  const parents = new Map<number, number>();
  for (const candidate of queue) {
    for (const entry of choices[candidate]) {
      if (parents.has(entry)) continue;
      parents.set(entry, candidate);
      const assigned = byInventory.get(entry);
      if (assigned !== undefined) queue.push(assigned);
      else {
        // Move earlier rows along this path so an ambiguous row need not steal a unique match.
        let next: number | undefined = entry;
        while (next !== undefined) {
          const owner = parents.get(next)!;
          byInventory.set(next, owner);
          const previous = byRow.get(owner);
          byRow.set(owner, next);
          next = previous;
        }
        return;
      }
    }
  }
}

function matchedGrypeRows(choices: number[][]): number {
  const byRow = new Map<number, number>();
  const byInventory = new Map<number, number>();
  for (const row of choices.keys()) assignGrypeRow(row, choices, byRow, byInventory);
  return byInventory.size;
}

const GRYPE_PACKAGE_REPORT =
  /^(?:A \S+ vulnerability in \S+ package: |Package )(.+?), version (\S+) was found(?:\s|$)/;

function assessGrypeFindings(
  findings: SecurityCheckResult[] | undefined,
  required: InventoryFinding[],
) {
  const identities = grypeInventoryByIdentity(required);
  const choices: number[][] = [];
  const counted = new Set<string>();
  let unbound = false;
  const projected = findings?.map((finding) => {
    const [summary, packageName, version] = GRYPE_PACKAGE_REPORT.exec(finding.detail) ?? [];
    const candidates = identities.get(JSON.stringify([finding.name, packageName, version])) ?? [];
    const files = grypeClaimedFiles(finding);
    const witnesses = candidates.filter((option) =>
      files.every((file) => option.sourceFiles.includes(file)),
    );
    const bound = files.filter((file) =>
      candidates.some((option) => option.sourceFiles.includes(file)),
    );
    unbound ||= files.length !== bound.length || Boolean(finding.findingSources?.length);
    const key = JSON.stringify([finding.name, finding.detail]);
    if (!counted.has(key)) {
      counted.add(key);
      choices.push(witnesses.map(({ index }) => index));
    }
    return projectGrypeFinding(finding, bound, witnesses, summary);
  });
  return { findings: projected, unbound, matched: matchedGrypeRows(choices) };
}

function bindGrypeFindings(
  scanner: ScannerDef,
  settled: SettledScan,
  evidence?: ScannerEvidence,
): SettledScan {
  if (scanner.evidence !== "grype-directory" && scanner.evidence !== "grype-sbom") return settled;
  const required = evidence?.status === "complete" ? (evidence.requiredFindings ?? []) : [];
  const { findings, unbound, matched } = assessGrypeFindings(settled.findings, required);
  if (settled.run.status !== "ran" || evidence?.status !== "complete")
    return { ...settled, findings };
  const missing = matched < required.length;
  if (!unbound && !missing && !findings?.some((finding) => finding.scanIncomplete))
    return { ...settled, findings };
  const reason = unbound
    ? "Grype reported a finding source outside its matching package inventory"
    : missing
      ? "The inventory reports findings missing from the scanner report"
      : "Grype reported a finding without a matching package inventory entry";
  return { run: { ...settled.run, status: "partial", reportGap: "partial", reason }, findings };
}

function applyScannerEvidence(settled: SettledScan, evidence?: ScannerEvidence): SettledScan {
  if (!evidence) return settled;
  const run = settled.run;
  if (evidence.status === "complete") {
    const scoped = {
      ...run,
      ...(evidence.packageCount === undefined ? {} : { packageCount: evidence.packageCount }),
      ...(evidence.checkCount === undefined ? {} : { checkCount: evidence.checkCount }),
      ...(evidence.fileCount === undefined ? {} : { fileCount: evidence.fileCount }),
      ...(evidence.targetFiles === undefined ? {} : { targetFiles: evidence.targetFiles }),
      ...(evidence.imageId === undefined ? {} : { imageId: evidence.imageId }),
    };
    return { ...settled, run: scoped };
  }
  if (run.status !== "ran") return settled;
  if (evidence.status === "not-applicable" && run.findings === 0)
    return {
      ...settled,
      run: { ...run, status: "not-applicable", noTarget: true, reason: evidence.reason },
    };
  const reportGap = evidence.status === "partial" ? evidence.reportGap : "partial";
  return { ...settled, run: { ...run, status: "partial", reportGap, reason: evidence.reason } };
}

function settleReport(
  scannerId: string,
  outcome: IngestOutcome,
  problems: ScannerRun | undefined,
): SettledScan {
  if (!outcome.ok) {
    const status = outcome.reportGap === "partial" ? "partial" : "error";
    const reason = outcome.reportGap === "missing" && problems ? problems.reason : outcome.reason;
    return { run: { id: scannerId, status, findings: 0, reportGap: outcome.reportGap, reason } };
  }
  const findings = outcome.findings;
  if (problems) return { run: problems, findings };
  const run: ScannerRun = { id: scannerId, status: "ran", findings: findings.length };
  if (outcome.coverage === "partial") {
    run.status = "partial";
    run.reportGap = outcome.reportGap ?? "partial";
    run.reason = outcome.notes?.join(" ");
  }
  return { run, findings };
}
