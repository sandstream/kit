/**
 * SARIF 2.1.0 reader for `kit ingest`: one SARIF result becomes one `SecurityCheckResult`.
 * Pure (string in → findings out); split from `ingest.ts`, which keeps the strict reader.
 */
import type { SecurityCheckResult } from "../check-security.js";
import { checkFindingEvidence } from "../check-finding-evidence.js";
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
 * SARIF 2.1.0 §3.27.23: a result is suppressed when it carries suppressions and each one is accepted
 * (a missing `status` means accepted). An `underReview` or `rejected` suppression keeps it a finding.
 */
function acceptsSuppression(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && (value.status === undefined || value.status === "accepted");
}

function suppressionState(list: unknown): "active" | "accepted" | "unjustified" {
  if (!Array.isArray(list) || list.length === 0 || !list.every(acceptsSuppression)) return "active";
  return list.every(
    ({ justification }) => falsePositiveMarkSchema.safeParse({ reason: justification }).success,
  )
    ? "accepted"
    : "unjustified";
}

function sarifRules(run: SarifRun): Map<string, SarifRule> {
  const rules = new Map<string, SarifRule>();
  for (const rule of run.tool?.driver?.rules ?? []) if (rule.id) rules.set(rule.id, rule);
  return rules;
}

interface SarifTally {
  suppressed: number;
  unjustifiedSuppressions: number;
  malformedEvidence: boolean;
}

function keepSarifResult(res: SarifResult, tally: SarifTally): boolean {
  if (SARIF_NOT_FAILED.has(String(res.kind))) return false;
  const suppression = suppressionState(res.suppressions);
  if (suppression === "accepted") {
    tally.suppressed++;
    return false;
  }
  if (suppression === "unjustified") tally.unjustifiedSuppressions++;
  return true;
}

function sarifRuleIdentity(res: SarifResult, rules: SarifRule[] | undefined) {
  const indexed = indexedSarifEntry(rules, res.ruleIndex) as SarifRule | undefined;
  const indexedId = indexed?.id;
  const ruleId = res.ruleId ?? indexedId;
  const invalidIndex =
    res.ruleIndex !== undefined && res.ruleIndex !== -1 && !validatedFindingLabel(indexedId);
  const invalidRule = ruleId !== undefined && !validatedFindingLabel(ruleId);
  return {
    ruleId,
    pattern: ruleId ?? (invalidIndex ? null : undefined),
    malformed: invalidIndex || invalidRule,
  };
}

function sarifFindingProvenance(run: SarifRun, res: SarifResult, pattern: unknown, tool: string) {
  // Grype emits a GitHub-compatible placeholder for every line, even for SBOM matches.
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
  tally: SarifTally,
): SarifFinding | undefined {
  const driver = run.tool?.driver;
  const tool = driver?.name ?? "sarif";
  const identity = sarifRuleIdentity(res, driver?.rules);
  const { evidence, sources, malformed } = sarifFindingProvenance(run, res, identity.pattern, tool);
  tally.malformedEvidence ||= malformed || identity.malformed;
  if (!keepSarifResult(res, tally)) return undefined;
  const { ruleId } = identity;
  const rule = ruleId === undefined ? undefined : rulesById.get(ruleId);
  const finding = sarifFinding(tool, res, ruleId, rule, evidence);
  if (sources.length) finding.findingSources = sources;
  return finding;
}

/** Read a validated result before deduplication, with its own run metadata. */
export function sarifResultReader(
  run: SarifRun,
): (result: SarifResult) => SecurityCheckResult | undefined {
  const rules = sarifRules(run);
  const tally = { suppressed: 0, unjustifiedSuppressions: 0, malformedEvidence: false };
  return (result) => readSarifFinding(run, result, rules, tally);
}

function validateSarifFinding(finding: SarifFinding): SarifFinding {
  const { fingerprint, occurrences } = finding;
  return { ...checkFindingEvidence({ ...finding, hasFindings: true }), fingerprint, occurrences };
}

export function sarifFindings(
  log: SarifLog,
  tally: SarifTally = { suppressed: 0, unjustifiedSuppressions: 0, malformedEvidence: false },
  { requireFindingEvidence = false }: { requireFindingEvidence?: boolean } = {},
): SarifFinding[] {
  const out: SarifFinding[] = [];
  for (const run of log.runs ?? []) {
    const rulesById = sarifRules(run);
    for (const res of run.results ?? []) {
      const finding = readSarifFinding(run, res, rulesById, tally);
      if (finding) out.push(requireFindingEvidence ? validateSarifFinding(finding) : finding);
    }
  }
  return collapseDuplicates(out);
}
