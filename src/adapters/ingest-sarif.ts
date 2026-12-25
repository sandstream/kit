/**
 * SARIF 2.1.0 reader for `kit ingest`: one SARIF result becomes one `SecurityCheckResult`.
 * Pure (string in → findings out); split from `ingest.ts`, which keeps the strict reader.
 */
import type { SecurityCheckResult } from "../security-types.js";
import { falsePositiveMarkSchema } from "../finding-evidence.js";
import type { RuleRef } from "../rules/catalog.js";
import { validatedFindingLabel, type SourceEvidence } from "../reported-source-evidence.js";
import {
  firstReportedSarifFile,
  indexedSarifEntry,
  readSarifFindingSources,
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
  sarifSourceEvidence,
} from "../sarif-source-evidence.js";
import { sanitizeDisplayText } from "../display-text.js";

import {
  collapseDuplicates,
  sarifFingerprint,
  type SarifFinding,
  type SarifResult,
} from "./ingest-sarif-dedupe.js";

type Severity = NonNullable<SecurityCheckResult["severity"]>;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** GitHub's SARIF convention: `security-severity` is a CVSS 0–10 string. */
function cvssToSeverity(raw: string | undefined): Severity | undefined {
  if (raw === undefined) return undefined;
  const n = Number.parseFloat(raw);
  if (Number.isNaN(n)) return undefined;
  if (n >= 9) return "critical";
  if (n >= 7) return "high";
  if (n >= 4) return "medium";
  return "low";
}

/** SARIF `level` fallback when no numeric severity is present. */
function levelToSeverity(level: string | undefined): Severity {
  switch ((level ?? "").toLowerCase()) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    default:
      return "low"; // note / none / missing
  }
}

/** A CWE citation if any rule tag looks like `CWE-79` / `cwe-79` / `external/cwe/cwe-89`. */
function cweRuleFromTags(tags: string[] | undefined): RuleRef | undefined {
  for (const t of tags ?? []) {
    const m = /cwe[-/]?(\d+)/i.exec(t);
    if (m) {
      const n = m[1];
      return {
        id: `CWE-${n}`,
        source: "cwe",
        ref: `https://cwe.mitre.org/data/definitions/${n}.html`,
        title: `CWE-${n}`,
      };
    }
  }
  return undefined;
}

// ---- SARIF (minimal shape — only the fields we read) ----
interface SarifRule {
  id?: string;
  defaultConfiguration?: { level?: string };
  properties?: { tags?: string[]; "security-severity"?: string };
}
export interface SarifRun {
  properties?: Record<string, unknown>;
  artifacts?: unknown;
  tool?: { driver?: { name?: string; rules?: SarifRule[] } };
  results?: SarifResult[];
}
export interface SarifLog {
  runs?: SarifRun[];
}

function sarifLocation(res: SarifResult, evidence: SourceEvidence): string {
  if (evidence.status === "located") {
    const { file, line } = evidence.locations[0];
    return ` (${file}:${line})`;
  }
  const uri =
    firstReportedSarifFile(evidence) ?? res.locations?.[0]?.physicalLocation?.artifactLocation?.uri;
  return typeof uri === "string" && uri && sanitizeDisplayText(uri) === uri ? ` (${uri})` : "";
}

function sarifSeverity(res: SarifResult, rule: SarifRule | undefined): Severity {
  const cvss = res.properties?.["security-severity"] ?? rule?.properties?.["security-severity"];
  return cvssToSeverity(cvss) ?? levelToSeverity(res.level ?? rule?.defaultConfiguration?.level);
}

/**
 * `level: none` says that severity does not apply to the result (SARIF 2.1.0 §3.27.10). With no
 * `security-severity` either, nothing rates the result, so it is information and not a LOW failure
 * (owner decision B289). An absent level is `warning` by the standard and stays a finding, and so
 * does a result that says `fail` or `review`.
 */
function isInformation(res: SarifResult, rule: SarifRule | undefined): boolean {
  if (res.kind === "fail" || res.kind === "review") return false;
  const rated = res.properties?.["security-severity"] ?? rule?.properties?.["security-severity"];
  const level = res.level ?? rule?.defaultConfiguration?.level;
  return rated === undefined && String(level).toLowerCase() === "none";
}

function sarifFinding(
  tool: string,
  res: SarifResult,
  ruleId: string | undefined,
  rule: SarifRule | undefined,
  sourceEvidence: SourceEvidence,
): SarifFinding {
  const ruleName = ruleId ?? "(rule)";
  return {
    category: "exposure",
    name: `${tool}: ${ruleName}`,
    status: res.kind === "review" ? "warn" : "fail",
    detail: `${res.message?.text ?? ruleName}${sarifLocation(res, sourceEvidence)}`,
    sourceEvidence,
    severity: sarifSeverity(res, rule),
    rule: cweRuleFromTags(rule?.properties?.tags),
    fingerprint: sarifFingerprint(res, sourceEvidence, ruleId),
    occurrences: 1,
  };
}

export function parseSarif(json: string): SecurityCheckResult[] {
  let log: unknown;
  try {
    log = JSON.parse(json);
  } catch {
    return [];
  }
  return isRecord(log) ? sarifFindings(log as SarifLog) : [];
}

/**
 * SARIF kinds that say the rule was evaluated and nothing is wrong. A scanner such as Strix writes its
 * coverage rows this way. `open` (Nuclei marks every result open), `fail` and an absent kind stay
 * failures; `review` (a person must still look) is a warning.
 */
const SARIF_NOT_FAILED = new Set(["pass", "notApplicable", "informational"]);

/**
 * SARIF 2.1.0 §3.27.23 treats missing status as accepted. Kit also requires a valid reason
 * for every accepted mark. Under-review and rejected marks leave the finding active.
 */
function acceptsSuppression(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && (value.status === undefined || value.status === "accepted");
}

const hasReason = ({ justification }: Record<string, unknown>): boolean =>
  falsePositiveMarkSchema.safeParse({ reason: justification }).success;

/**
 * An `inSource` mark is a comment in the reviewed source, such as Semgrep's `// nosemgrep`; Semgrep
 * 1.184.0 writes it as `{ kind: "inSource" }` with no justification. It suppresses the result and is
 * counted as a suppression without a recorded reason. Any other unreasoned mark keeps the finding.
 */
function suppressionState(list: unknown): "active" | "accepted" | "inSource" | "unjustified" {
  if (!Array.isArray(list) || list.length === 0 || !list.every(acceptsSuppression)) return "active";
  const unreasoned = list.filter((mark) => !hasReason(mark));
  if (unreasoned.length === 0) return "accepted";
  return unreasoned.every(({ kind }) => kind === "inSource") ? "inSource" : "unjustified";
}

export interface SuppressionTally {
  /** Results with `level: none` and no other rating: information, not findings. */
  informational: number;
  suppressed: number;
  inSourceSuppressions: number;
  unjustifiedSuppressions: number;
}

type SarifReadTally = SuppressionTally & { malformedEvidence: boolean };

function sarifRules(entries: SarifRule[]): Map<string, SarifRule> {
  const rules = new Map<string, SarifRule>();
  for (const rule of entries) if (rule.id) rules.set(rule.id, rule);
  return rules;
}

/** Count the result's suppression state. True when the suppression leaves the result out. */
function leftOutBySuppression(list: unknown, tally: SuppressionTally): boolean {
  const state = suppressionState(list);
  if (state === "accepted") tally.suppressed++;
  else if (state === "inSource") tally.inSourceSuppressions++;
  else if (state === "unjustified") tally.unjustifiedSuppressions++;
  return state === "accepted" || state === "inSource";
}

function sarifRuleIdentity(res: SarifResult, rules: SarifRule[] | undefined) {
  const indexed = indexedSarifEntry(rules, res.ruleIndex) as SarifRule | undefined;
  const ruleId = res.ruleId ?? indexed?.id;
  const invalidIndex =
    res.ruleIndex !== undefined && res.ruleIndex !== -1 && !validatedFindingLabel(indexed?.id);
  return {
    ruleId,
    pattern: ruleId ?? (invalidIndex ? null : undefined),
    malformed: invalidIndex || (ruleId !== undefined && !validatedFindingLabel(ruleId)),
  };
}

function hasSarifSource(evidence: SourceEvidence | undefined): boolean {
  return evidence?.status === "located" || Boolean(evidence?.reported?.length);
}

function verifySarifSources(finding: SarifFinding, malformed: boolean): SarifFinding {
  const sources = finding.findingSources ?? [];
  const incomplete =
    malformed ||
    (!hasSarifSource(finding.sourceEvidence) && sources.length === 0) ||
    sources.some(
      ({ evidence, archiveEvidence }) =>
        evidence.status === "invalid" || (!archiveEvidence && !hasSarifSource(evidence)),
    );
  return {
    ...finding,
    hasFindings: true,
    ...(incomplete ? { didNotRun: true, scanIncomplete: true } : {}),
  };
}

function sarifFindingProvenance(run: SarifRun, res: SarifResult, pattern: unknown, tool: string) {
  // Grype writes compatibility positions even when its findings have no source line.
  const grype = tool.toLowerCase() === "grype";
  const { evidence, malformed } = sarifSourceEvidence(
    res.locations,
    run.artifacts,
    pattern,
    res.properties?.[SARIF_REPORTED_SOURCES_PROPERTY],
    !grype,
  );
  const nested = res.properties?.[SARIF_FINDING_SOURCES_PROPERTY];
  const sourceDetails = readSarifFindingSources(grype ? undefined : nested);
  return {
    evidence,
    sources: sourceDetails.sources,
    malformed: malformed || sourceDetails.malformed || (grype && nested !== undefined),
  };
}

function readSarifFinding(
  run: SarifRun,
  res: SarifResult,
  rulesById: ReadonlyMap<string, SarifRule>,
  tally: SarifReadTally,
  requireFindingEvidence: boolean,
): SarifFinding | undefined {
  const driver = run.tool?.driver;
  const tool = driver?.name ?? "sarif";
  const { ruleId, pattern, malformed: malformedRule } = sarifRuleIdentity(res, driver?.rules);
  const { evidence, sources, malformed } = sarifFindingProvenance(run, res, pattern, tool);
  const malformedSource = malformed || malformedRule;
  tally.malformedEvidence ||= malformedSource;
  if (SARIF_NOT_FAILED.has(String(res.kind)) || leftOutBySuppression(res.suppressions, tally))
    return undefined;
  const rule = ruleId === undefined ? undefined : rulesById.get(ruleId);
  if (isInformation(res, rule)) {
    tally.informational++;
    return undefined;
  }
  const finding = sarifFinding(tool, res, ruleId, rule, evidence);
  if (sources.length) finding.findingSources = sources;
  return requireFindingEvidence ? verifySarifSources(finding, malformedSource) : finding;
}

export function sarifFindings(
  log: SarifLog,
  tally: SarifReadTally = {
    informational: 0,
    suppressed: 0,
    inSourceSuppressions: 0,
    unjustifiedSuppressions: 0,
    malformedEvidence: false,
  },
  { requireFindingEvidence = false }: { requireFindingEvidence?: boolean } = {},
): SarifFinding[] {
  const out: SarifFinding[] = [];
  for (const run of log.runs ?? []) {
    const rulesById = sarifRules(run.tool?.driver?.rules ?? []);
    for (const res of run.results ?? []) {
      const finding = readSarifFinding(run, res, rulesById, tally, requireFindingEvidence);
      if (finding) out.push(finding);
    }
  }
  return collapseDuplicates(out);
}
