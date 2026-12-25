/**
 * Scanner-output ingestion adapters: one parser per *format*, not per tool.
 *
 * SARIF 2.1.0 is emitted by semgrep, CodeQL, Trivy, Grype, …; OSV-scanner JSON by
 * osv-scanner and others. Normalizing the format (not each tool) lets kit ingest
 * any SARIF/OSV-emitting scanner into its own `SecurityCheckResult` shape — so the
 * finding ledger, citations, and severity ranking work uniformly across engines.
 *
 * Pure (string in → findings out); no I/O, so it's fully fixture-tested.
 */
import type { AdvisoryPackage } from "../advisory-import-fact.js";
import type { SecurityCheckResult } from "../security-types.js";
import { readOsvSource } from "../osv-report.js";
import {
  reportedFindingLabels,
  validatedFindingLabel,
  type FindingSource,
} from "../reported-source-evidence.js";
import type { RuleRef } from "../rules/catalog.js";
import { ingestCloudflareAudit } from "./ingest-cloudflare-audit.js";
import { parseSarif, sarifFindings, type SarifRun, type SuppressionTally } from "./ingest-sarif.js";

export { parseSarif };

type Severity = NonNullable<SecurityCheckResult["severity"]>;
const FINDING_EVIDENCE_GAP = "Some findings' source evidence could not be verified.";

// ---- OSV-scanner JSON (minimal shape) ----
interface OsvVuln {
  id?: string;
  aliases?: string[];
  summary?: string;
  database_specific?: { severity?: string };
}
interface OsvPackage {
  package?: { name?: string; ecosystem?: string; version?: string; commit?: string };
  vulnerabilities?: OsvVuln[];
}
interface OsvResult {
  source?: unknown;
  packages?: OsvPackage[];
}
interface OsvLog {
  results?: OsvResult[];
}

const OSV_RULE: RuleRef = {
  id: "OWASP-A06",
  source: "owasp",
  ref: "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
  title: "Vulnerable and Outdated Components",
};

function osvSeverity(v: OsvVuln): Severity {
  switch ((v.database_specific?.severity ?? "").toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "moderate":
    case "medium":
      return "medium";
    case "low":
      return "low";
    default:
      // A reported vuln with an unknown label is still worth flagging high.
      return "high";
  }
}

export function parseOsv(json: string): SecurityCheckResult[] {
  let log: OsvLog;
  try {
    const parsed: unknown = JSON.parse(json);
    if (parsed === null || typeof parsed !== "object") return []; // non-object → [] (contract)
    log = parsed as OsvLog;
  } catch {
    return [];
  }
  return osvFindings(log);
}

function osvFindings(log: OsvLog): SecurityCheckResult[] {
  const out: SecurityCheckResult[] = [];
  for (const r of log.results ?? []) {
    const file = osvSourceFile(r.source);
    const invalidSource = r.source !== undefined && file === undefined;
    for (const p of r.packages ?? []) out.push(...osvPackageFindings(p, file, invalidSource));
  }
  return out;
}

/** A dependency finding also says which package it is about, for the import fact beside it. */
type DependencyFinding = SecurityCheckResult & { package?: AdvisoryPackage };

/** The package as the report names it. Absent when the report gives no name. */
function osvPackageRef(p: OsvPackage): { package?: AdvisoryPackage } {
  const { name, ecosystem } = p.package ?? {};
  if (typeof name !== "string") return {};
  return { package: typeof ecosystem === "string" ? { name, ecosystem } : { name } };
}

function osvSourceFile(value: unknown): string | undefined {
  const source = readOsvSource(value);
  return source && validatedFindingLabel(source.type)
    ? validatedFindingLabel(source.path)
    : undefined;
}

function osvFindingAssociation(pkg: OsvPackage["package"]) {
  const name = validatedFindingLabel(pkg?.name);
  const version = validatedFindingLabel(pkg?.version);
  const ecosystem = validatedFindingLabel(pkg?.ecosystem);
  const revision = pkg?.commit;
  const target: Pick<FindingSource, "package" | "revision"> = {
    ...(name && ecosystem && { package: { ecosystem, name, ...(version && { version }) } }),
    ...(isGitCommitHash(revision) && { revision }),
  };
  return { affected: name && version ? [{ name, version }] : undefined, target };
}

function osvPackageFindings(
  p: OsvPackage,
  file: string | undefined,
  invalidSource: boolean,
): DependencyFinding[] {
  const name = p.package?.name ?? "(package)";
  const ver = p.package?.version ? `@${p.package.version}` : "";
  const { affected, target } = osvFindingAssociation(p.package);
  return (p.vulnerabilities ?? []).map((v) => {
    const severity = osvSeverity(v);
    const labels = reportedFindingLabels(file, v.id);
    const evidence = invalidSource ? { ...labels, status: "invalid" as const } : labels;
    return {
      category: "dependency",
      name: `${name}${ver}: ${v.id ?? "vuln"}`,
      status: "fail",
      detail: v.summary ?? v.id ?? "known vulnerability",
      severity,
      rule: OSV_RULE,
      sourceEvidence: evidence,
      findingSources: [{ severity, evidence, ...target }],
      ...(affected && { affected }),
      ...osvAliases(v),
      ...osvPackageRef(p),
    };
  });
}

const ADVISORY_ALIAS = /^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i;

/**
 * The CVE/GHSA ids OSV lists as the same vulnerability. An npm advisory is keyed by its GHSA id,
 * and the CVE that CISA KEV and EPSS know it by is only in `aliases`. Anything else is dropped.
 */
function osvAliases(v: OsvVuln): { aliases?: string[] } {
  if (!Array.isArray(v.aliases)) return {};
  const ids = v.aliases.filter((a): a is string => typeof a === "string" && ADVISORY_ALIAS.test(a));
  return ids.length > 0 ? { aliases: ids.slice(0, 20).map((a) => a.toUpperCase()) } : {};
}

export type IngestFormat = "sarif" | "osv" | "cloudflare-audit";

/** Dispatch to the right parser. Unknown format → []. Lenient: malformed input → []. */
export function ingest(format: IngestFormat, json: string): SecurityCheckResult[] {
  if (format === "cloudflare-audit") {
    const outcome = ingestStrict(format, json);
    return outcome.ok ? outcome.findings : [];
  }
  return format === "sarif" ? parseSarif(json) : format === "osv" ? parseOsv(json) : [];
}

export type IngestGap = "missing" | "partial" | "malformed" | "unsupported";

export interface DeclaredScannerCoverage {
  id: string;
  status: string;
  findings: number;
  reportGap?: IngestGap;
}

export type IngestOutcome = (
  | {
      ok: true;
      findings: SecurityCheckResult[];
      notes?: string[];
      coverage?: "partial";
      reportGap?: IngestGap;
      informational?: number; // SARIF `level: none`, unrated: counted, not findings
      /** SARIF results left out because each accepted suppression has a reason. */
      suppressed?: number;
      /** SARIF results left out by a source comment (`inSource`) that records no reason. */
      inSourceSuppressions?: number;
      unjustifiedSuppressions?: number;
    }
  | { ok: false; reason: string; reportGap?: IngestGap }
) & { scannerCoverage?: DeclaredScannerCoverage[] };

type FieldCheck = (value: unknown) => boolean;
const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isString: FieldCheck = (value) => typeof value === "string";
const isLine: FieldCheck = (value) =>
  typeof value === "number" && Number.isInteger(value) && value > 0;
const arrayOf =
  (check: FieldCheck): FieldCheck =>
  (value) =>
    Array.isArray(value) && value.every(check);

/** Validate consumed fields when present. Scanner extensions remain permitted. */
function fields(checks: Record<string, FieldCheck>): FieldCheck {
  return (value) =>
    isRecord(value) &&
    Object.entries(checks).every(([key, check]) => value[key] === undefined || check(value[key]));
}

const sarifProperties = fields({ "security-severity": isString, tags: arrayOf(isString) });
const sarifNotifications = arrayOf(fields({ level: isString }));
const sarifInvocation: FieldCheck = (value) =>
  isRecord(value) &&
  typeof value.executionSuccessful === "boolean" &&
  fields({
    toolExecutionNotifications: sarifNotifications,
    toolConfigurationNotifications: sarifNotifications,
  })(value);

const sarifFindingFields = fields({
  ruleId: isString,
  ruleIndex: isSarifIndex,
  level: isString,
  message: fields({ text: isString }),
  properties: sarifProperties,
});
const sarifLocationFields = fields({
  locations: arrayOf(
    fields({
      physicalLocation: fields({
        artifactLocation: fields({ uri: isString, index: isSarifIndex }),
        region: fields({ startLine: isLine }),
      }),
    }),
  ),
});
const sarifResult: FieldCheck = (value) => sarifFindingFields(value) && sarifLocationFields(value);

function isSarifIndex(value: unknown): boolean {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= -1;
}

function recoverableSarifResult(value: unknown): boolean {
  if (sarifResult(value)) return true;
  if (!isRecord(value) || !sarifFindingFields(value)) return false;
  return nonBlank(value.ruleId) || (typeof value.ruleIndex === "number" && value.ruleIndex >= 0);
}

const sarifRunFields = fields({
  tool: fields({
    driver: fields({
      name: isString,
      rules: arrayOf(
        fields({
          id: isString,
          properties: sarifProperties,
          defaultConfiguration: fields({ level: isString }),
        }),
      ),
    }),
  }),
  invocations: arrayOf(sarifInvocation),
});
function sarifRunWithResults(value: unknown, check: FieldCheck): value is Record<string, unknown> {
  if (!isRecord(value) || !isRecord(value.tool) || !isRecord(value.tool.driver)) return false;
  const name = value.tool.driver.name;
  return (
    nonBlank(name) &&
    sarifRunFields(value) &&
    (value.results == null || arrayOf(check)(value.results))
  );
}

function sarifRun(value: unknown): value is Record<string, unknown> {
  return sarifRunWithResults(value, sarifResult);
}

/** Read only validated records when a peer record damages the report. */
function readableSarifRun(value: unknown): Record<string, unknown> | undefined {
  if (sarifRun(value)) return value;
  if (!isRecord(value)) return undefined;
  const results = Array.isArray(value.results)
    ? value.results.filter(recoverableSarifResult)
    : undefined;
  const invocations = Array.isArray(value.invocations)
    ? value.invocations.filter(sarifInvocation)
    : undefined;
  const recovered = { ...value, results, invocations };
  return sarifRunWithResults(recovered, recoverableSarifResult) ? recovered : undefined;
}

const osvVulnerabilityFields = fields({
  id: isString,
  summary: isString,
  database_specific: fields({ severity: isString }),
});
const osvPackageIdentity = fields({
  name: isString,
  ecosystem: isString,
  version: isString,
  commit: isString,
});
const osvPackageFields = fields({
  package: osvPackageIdentity,
  vulnerabilities: arrayOf(osvVulnerability),
});

function nonBlank(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function osvVulnerability(value: unknown): value is OsvVuln & { id: string } {
  return isRecord(value) && nonBlank(value.id) && osvVulnerabilityFields(value);
}

function identifiedOsvPackage(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return (
    isGitCommitHash(value.commit) ||
    (nonBlank(value.name) && nonBlank(value.version) && nonBlank(value.ecosystem))
  );
}

function isGitCommitHash(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i.test(value);
}

function completeOsvGroups(groups: unknown, ids: ReadonlySet<string>): boolean {
  if (groups === undefined) return true;
  if (!Array.isArray(groups)) return false;
  return groups.every(
    (group: unknown) =>
      isRecord(group) &&
      Array.isArray(group.ids) &&
      group.ids.length > 0 &&
      group.ids.every((id: unknown) => nonBlank(id) && ids.has(id)),
  );
}

function osvPackage(value: unknown): value is OsvPackage {
  if (!isRecord(value) || !osvPackageFields(value)) return false;
  const vulnerabilities = Array.isArray(value.vulnerabilities) ? value.vulnerabilities : [];
  const ids = new Set(vulnerabilities.map((vulnerability: { id: string }) => vulnerability.id));
  return (
    completeOsvGroups(value.groups, ids) && (ids.size > 0 || identifiedOsvPackage(value.package))
  );
}

function osvResult(value: unknown): value is OsvResult {
  return (
    isRecord(value) &&
    (value.source === undefined || osvSourceFile(value.source) !== undefined) &&
    Array.isArray(value.packages) &&
    value.packages.every(osvPackage)
  );
}

function readableOsvIdentity(value: unknown): OsvPackage["package"] {
  if (!isRecord(value)) return undefined;
  return {
    name: nonBlank(value.name) ? value.name : undefined,
    ecosystem: nonBlank(value.ecosystem) ? value.ecosystem : undefined,
    version: nonBlank(value.version) ? value.version : undefined,
    commit: isGitCommitHash(value.commit) ? value.commit : undefined,
  };
}

function readableOsvPackage(value: unknown): OsvPackage | undefined {
  if (osvPackage(value)) return value;
  if (!isRecord(value)) return undefined;
  const vulnerabilities = Array.isArray(value.vulnerabilities)
    ? value.vulnerabilities.filter(osvVulnerability)
    : [];
  const recovered = {
    package: readableOsvIdentity(value.package),
    vulnerabilities,
  };
  return osvPackage(recovered) ? recovered : undefined;
}

function readableOsvResult(value: unknown): OsvResult | undefined {
  if (osvResult(value)) return value;
  if (!isRecord(value) || !Array.isArray(value.packages)) return undefined;
  const packages = value.packages.map(readableOsvPackage).filter((entry) => entry !== undefined);
  return { packages, source: value.source };
}

function verifyOsvSource(finding: SecurityCheckResult): SecurityCheckResult {
  const source = finding.sourceEvidence;
  if (source?.status === "missing" && source.reported?.length)
    return { ...finding, hasFindings: true };
  return { ...finding, hasFindings: true, didNotRun: true, scanIncomplete: true };
}

function ingestOsvReport(parsed: unknown): IngestOutcome {
  if (!isRecord(parsed)) return reportFailure("malformed", "not an OSV report");
  const { results } = parsed;
  if (results === null) return reportFailure("missing", "OSV report has no results array");
  if (!Array.isArray(results)) return reportFailure("malformed", "invalid OSV report structure");
  const complete = results.every(osvResult);
  const readable = complete
    ? results
    : results.map(readableOsvResult).filter((entry) => entry !== undefined);
  const findings = osvFindings({ results: readable }).map(verifyOsvSource);
  if (!complete)
    return incompleteReport("malformed", findings, ["The OSV report contains invalid records."]);
  return findings.some(({ scanIncomplete }) => scanIncomplete)
    ? incompleteReport("partial", findings, [FINDING_EVIDENCE_GAP])
    : { ok: true, findings };
}

function reportFailure(reportGap: IngestGap, reason: string): IngestOutcome {
  return { ok: false, reportGap, reason };
}

function incompleteReport(
  reportGap: IngestGap,
  findings: SecurityCheckResult[],
  notes: string[],
): IngestOutcome {
  return findings.length > 0
    ? { ok: true, findings, coverage: "partial", reportGap, notes }
    : reportFailure(reportGap, notes.join(" ") + " Scan coverage is unverified.");
}

function hasErrorNotification(notifications: unknown): boolean {
  return (
    Array.isArray(notifications) &&
    notifications.some((entry) => isRecord(entry) && entry.level === "error")
  );
}

function sarifRunCoverage(run: Record<string, unknown>) {
  const invocations = Array.isArray(run.invocations) ? run.invocations.filter(isRecord) : [];
  return {
    hasResults: Array.isArray(run.results),
    stopped: invocations.some((entry) => entry.executionSuccessful === false),
    errors: invocations.some(
      (entry) =>
        hasErrorNotification(entry.toolExecutionNotifications) ||
        hasErrorNotification(entry.toolConfigurationNotifications),
    ),
  };
}

const SCANNER_STATUSES = new Set([
  "ran",
  "not-applicable",
  "not-installed",
  "no-token",
  "error",
  "partial",
  "timed-out",
]);
const REPORT_GAPS = new Set(["missing", "partial", "malformed", "unsupported"]);

function scannerCoverageEntry(value: unknown): value is DeclaredScannerCoverage {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    value.id.trim().length > 0 &&
    typeof value.status === "string" &&
    SCANNER_STATUSES.has(value.status) &&
    typeof value.findings === "number" &&
    Number.isSafeInteger(value.findings) &&
    value.findings >= 0 &&
    (value.reportGap === undefined ||
      (typeof value.reportGap === "string" && REPORT_GAPS.has(value.reportGap)))
  );
}

function kitScanCoverage(runs: SarifRun[]) {
  const scanners: DeclaredScannerCoverage[] = [];
  let malformed = false;
  let partial = false;
  for (const run of runs) {
    if (run.tool?.driver?.name !== "kit" || run.properties === undefined) continue;
    if (!isRecord(run.properties)) {
      malformed = true;
      continue;
    }
    const { scannerCoverage, scopeGaps } = run.properties;
    const scope = kitScopeCoverage(scopeGaps);
    const declared = kitDelegateCoverage(scannerCoverage);
    malformed ||= scope === "malformed" || declared.malformed;
    partial ||= scope === "partial" || declared.partial;
    for (const scanner of declared.scanners) scanners.push(scanner);
  }
  return { scanners, malformed, partial };
}

function kitScopeCoverage(scopeGaps: unknown): "none" | "malformed" | "partial" {
  if (scopeGaps === undefined) return "none";
  if (!Array.isArray(scopeGaps) || !scopeGaps.every(isRecord)) return "malformed";
  return scopeGaps.length ? "partial" : "none";
}

function kitDelegateCoverage(scannerCoverage: unknown) {
  const scanners: DeclaredScannerCoverage[] = [];
  if (scannerCoverage === undefined) return { scanners, malformed: false, partial: false };
  if (!Array.isArray(scannerCoverage)) return { scanners, malformed: true, partial: false };
  const records = scannerCoverage.filter(scannerCoverageEntry);
  let partial = !records.some(({ status }) => status === "ran");
  for (const { id, status, findings, reportGap } of records) {
    if (reportGap || (status !== "ran" && status !== "not-applicable")) partial = true;
    scanners.push({ id, status, findings, reportGap });
  }
  return { scanners, malformed: records.length !== scannerCoverage.length, partial };
}

/** Read findings and declared coverage from a SARIF 2.1.0 report. */
export function ingestSarifReport(parsed: unknown): IngestOutcome {
  if (!isRecord(parsed)) return reportFailure("malformed", "not a SARIF log");
  const { version, runs } = parsed;
  if (version !== undefined && typeof version !== "string")
    return reportFailure("malformed", "invalid SARIF version field");
  if (version !== undefined && version !== "2.1.0")
    return reportFailure("unsupported", "unsupported SARIF version (kit reads SARIF 2.1.0)");
  if (runs === null || (version === "2.1.0" && runs === undefined))
    return reportFailure("missing", "SARIF log has no runs array");
  if (!Array.isArray(runs)) return reportFailure("malformed", "invalid SARIF report structure");
  if (runs.length === 0) return reportFailure("missing", "SARIF log contains no runs");
  const readable = runs.map(readableSarifRun).filter(isRecord);
  const normalized = readable as SarifRun[];
  const tally = {
    informational: 0,
    suppressed: 0,
    inSourceSuppressions: 0,
    unjustifiedSuppressions: 0,
    malformedEvidence: false,
  };
  const findings = sarifFindings({ runs: normalized }, tally, { requireFindingEvidence: true });
  const declared = kitScanCoverage(normalized);
  const counted = sarifCoverage(readable, findings, {
    malformed: !runs.every(sarifRun) || declared.malformed || tally.malformedEvidence,
    declaredPartial: declared.partial,
  });
  const outcome = withSarifSuppressions(counted, tally);
  const scannerCoverage = declared.scanners;
  return scannerCoverage.length ? { ...outcome, scannerCoverage } : outcome;
}

function withSarifSuppressions(outcome: IngestOutcome, tally: SuppressionTally): IngestOutcome {
  if (!outcome.ok) return outcome;
  const { informational, suppressed, inSourceSuppressions, unjustifiedSuppressions } = tally;
  return {
    ...outcome,
    ...(informational ? { informational } : {}),
    ...(suppressed ? { suppressed } : {}),
    ...(inSourceSuppressions ? { inSourceSuppressions } : {}),
    ...(unjustifiedSuppressions ? { unjustifiedSuppressions } : {}),
  };
}

function sarifCoverage(
  runs: Record<string, unknown>[],
  findings: SecurityCheckResult[],
  { malformed, declaredPartial }: { malformed: boolean; declaredPartial: boolean },
): IngestOutcome {
  const coverage = runs.map(sarifRunCoverage);
  const stopped = coverage.some((run) => run.stopped);
  const errors = coverage.some((run) => run.errors);
  const missingResults = coverage.some((run) => !run.hasResults);
  const notes: string[] = [];
  if (stopped) notes.push("The SARIF report contains a stopped run (executionSuccessful: false).");
  if (errors) notes.push("The SARIF report contains an execution or configuration error.");
  if (missingResults) notes.push("At least one SARIF run has no results array.");
  if (declaredPartial) notes.push("The Kit SARIF report declares incomplete scan coverage.");
  if (malformed) notes.push("The SARIF report contains invalid records.");
  if (findings.some(({ scanIncomplete }) => scanIncomplete)) notes.push(FINDING_EVIDENCE_GAP);
  if (notes.length === 0) return { ok: true, findings };
  const missing =
    !stopped && !errors && !declaredPartial && coverage.every((run) => !run.hasResults);
  return incompleteReport(
    malformed ? "malformed" : missing ? "missing" : "partial",
    findings,
    notes,
  );
}

export function ingestStrict(format: IngestFormat, json: string): IngestOutcome {
  if (!json.trim()) return reportFailure("missing", "scanner report is empty");
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return reportFailure("malformed", "output is not valid JSON");
  }
  if (format === "sarif") return ingestSarifReport(parsed);
  if (format === "osv") return ingestOsvReport(parsed);
  if (format === "cloudflare-audit") return ingestCloudflareAudit(parsed);
  return { ok: false, reason: "unknown report format" };
}
