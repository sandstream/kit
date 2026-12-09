/**
 * Cloudflare security-audit skill → kit findings.
 *
 * The skill (github.com/cloudflare/security-audit-skill, MIT) has a model hunt for
 * vulnerabilities, then writes `findings.json` to `report-schema.json` and checks it with its
 * own deterministic validators. Every record carries a verdict:
 *
 *   confirmed         source trace, evidence, and likelihood/impact/overall severity
 *   needs_validation  an exact unresolved fact and no severity
 *   rejected          a candidate the audit disproved
 *
 * kit owns this ingest schema and the mapping, never the judgement (ADR-0007). `confirmed` is a
 * failing finding at its own overall severity, `needs_validation` a low warning marked
 * unverified, and `rejected` is counted in a note, never ingested. Repeated fingerprints
 * are invalid because the fingerprint is the stable key. kit-research
 * `twelve-security-repos-list-vs-kit` chose this adapter.
 *
 * The skill says whether a run finished in two other files of the same directory:
 * `run-metadata.json` (`run_status`) and `coverage-ledger.json` (one status per coverage unit).
 * `cloudflareRunFailure` reads them first. A run that does not say `complete`, or whose ledger
 * leaves a unit unfinished, is a failed run, whatever `findings.json` holds: no finding from an
 * incomplete run is evidence of a clean target (kit-research
 * `cloudflare-security-audit-skill-vs-kit`, `rig-reviewers-plan`).
 *
 * Pure: strings in, findings out. No file, network or model access.
 */
import type { SecurityCheckResult } from "../security-types.js";
import {
  collectSourceEvidence,
  reportedSourcePosition,
  validatedFindingLabel,
} from "../reported-source-evidence.js";
import type { IngestOutcome } from "./ingest.js";

type Severity = NonNullable<SecurityCheckResult["severity"]>;

const VERDICTS = new Set(["confirmed", "needs_validation", "rejected"]);
const SCORES = new Set(["informational", "low", "medium", "high", "critical"]);
/** Ledger unit states whose work was left undone (the skill's own validator lists them). */
const UNFINISHED = new Set(["planned", "in_progress", "candidate", "blocked", "deferred"]);
/** The run states the skill writes besides `complete`; any other value is echoed as unknown. */
const RUN_STATES = new Set(["in_progress", "incomplete"]);
/** At most this many unfinished units are named; the rest are counted. */
const NAMED_UNITS = 10;

interface TraceStep {
  kind?: string;
  file: string;
  line: number;
}

interface AuditRecord {
  verdict: "confirmed" | "needs_validation" | "rejected";
  fingerprint: string;
  title: string;
  trace: TraceStep[];
  severity?: { overall_severity: string };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const nonEmpty = (value: unknown): value is string => typeof value === "string" && value !== "";
const isStep = (value: unknown): boolean =>
  isRecord(value) &&
  validatedFindingLabel(value.file) !== undefined &&
  typeof value.line === "number" &&
  Number.isSafeInteger(value.line) &&
  value.line > 0;

function tracePattern(kind: unknown): string {
  const label = validatedFindingLabel(kind);
  return label && /^[a-z][a-z0-9_-]{0,63}$/i.test(label)
    ? "cloudflare-audit-" + label
    : "cloudflare-audit-trace";
}

/** Why a record cannot be ingested, or null. Only the fields kit reads are checked. */
function recordProblem(value: unknown, index: number): string | null {
  const at = `record ${index}`;
  if (!isRecord(value)) return `${at} is not an object`;
  if (!nonEmpty(value.verdict) || !VERDICTS.has(value.verdict))
    return `${at} has no known verdict (confirmed, needs_validation, rejected)`;
  if (!nonEmpty(value.fingerprint) || !nonEmpty(value.title))
    return `${at} lacks a fingerprint or title`;
  if (!Array.isArray(value.trace) || value.trace.length === 0 || !value.trace.every(isStep))
    return `${at} has no source trace with a safe file and a positive line`;
  if (value.verdict !== "confirmed") return null;
  const severity = value.severity;
  const overall = isRecord(severity) ? severity.overall_severity : undefined;
  return nonEmpty(overall) && SCORES.has(overall)
    ? null
    : `${at} is confirmed without an overall_severity`;
}

/** The step a finding points at: the sink when the trace names one, else its last step. */
function sinkOf(trace: TraceStep[]): TraceStep {
  return trace.find((step) => step.kind === "sink") ?? trace[trace.length - 1];
}

function toFinding(record: AuditRecord): SecurityCheckResult {
  const sink = sinkOf(record.trace);
  const where = `${sink.file}:${sink.line}`;
  const base = {
    category: "exposure" as const,
    name: `cloudflare-audit: ${record.fingerprint}`,
    sourceEvidence: collectSourceEvidence(
      record.trace.map(({ file, line, kind }) =>
        reportedSourcePosition(file, line, tracePattern(kind)),
      ),
    ),
  };
  if (record.verdict === "confirmed") {
    const overall = record.severity?.overall_severity ?? "low";
    const severity: Severity = overall === "informational" ? "low" : (overall as Severity);
    return {
      ...base,
      status: "fail",
      detail: `${record.title} (${where})`,
      severity,
    };
  }
  return {
    ...base,
    status: "warn",
    detail: `unverified, needs validation: ${record.title} (${where})`,
    severity: "low",
  };
}

/**
 * Map the valid records in a parsed `findings.json`. A damaged report can retain
 * findings with unique fingerprints and has partial coverage.
 */
export function ingestCloudflareAudit(parsed: unknown): IngestOutcome {
  if (!Array.isArray(parsed)) {
    return {
      ok: false,
      reportGap: "malformed",
      reason: "not a Cloudflare audit findings.json (not an array)",
    };
  }
  const seen = new Set<string>();
  const records = new Map<string, AuditRecord>();
  let problem: string | null = null;
  for (let i = 0; i < parsed.length; i++) {
    const value: unknown = parsed[i];
    const invalid = recordProblem(value, i);
    problem ??= invalid;
    if (!isRecord(value) || !nonEmpty(value.fingerprint)) continue;
    const { fingerprint } = value;
    if (seen.has(fingerprint)) {
      records.delete(fingerprint);
      problem ??= `record ${i} repeats a fingerprint`;
      continue;
    }
    seen.add(fingerprint);
    if (!invalid) records.set(fingerprint, value as unknown as AuditRecord);
  }
  const findings = [...records.values()].filter((r) => r.verdict !== "rejected").map(toFinding);
  const rejected = records.size - findings.length;
  const notes =
    rejected > 0 ? [`${rejected} candidate(s) the audit rejected were counted, not ingested.`] : [];
  if (problem) {
    const reason = `invalid Cloudflare audit report: ${problem}`;
    if (findings.length === 0) return { ok: false, reportGap: "malformed", reason };
    return {
      ok: true,
      findings,
      coverage: "partial",
      reportGap: "malformed",
      notes: [reason, ...notes],
    };
  }
  return { ok: true, findings, notes };
}

/** A report-supplied word kit may echo: a short identifier, else a neutral stand-in. */
function shown(value: unknown): string {
  return typeof value === "string" && /^[A-Za-z0-9][\w.:/-]{0,79}$/.test(value)
    ? value
    : "(unnamed)";
}

function parsedJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Why `run-metadata.json` does not say the run completed, or null when it does. */
function metadataProblem(text: string | undefined): string | null {
  if (text === undefined) return "run-metadata.json is missing, so the run never said it completed";
  const meta = parsedJson(text);
  if (!isRecord(meta)) return "run-metadata.json is not a JSON object";
  const status = meta.run_status;
  if (status === "complete") return null;
  const said =
    typeof status !== "string"
      ? "absent or not text"
      : RUN_STATES.has(status)
        ? JSON.stringify(status)
        : "an unknown value";
  const why = nonEmpty(meta.incomplete_reason) ? ` (${shown(meta.incomplete_reason)})` : "";
  return `run_status is ${said}${why}, not "complete"`;
}

/** Why `coverage-ledger.json` does not show every unit finished, or null when it does. */
function ledgerProblem(text: string | undefined): string | null {
  if (text === undefined) return "coverage-ledger.json is missing, so coverage is unverified";
  const ledger = parsedJson(text);
  if (!Array.isArray(ledger)) return "coverage-ledger.json is not an array";
  if (!ledger.every((unit) => isRecord(unit) && nonEmpty(unit.status)))
    return "coverage-ledger.json has a unit without a status";
  const open = (ledger as Record<string, string>[]).filter((unit) => UNFINISHED.has(unit.status));
  if (open.length === 0) return null;
  const named = open
    .slice(0, NAMED_UNITS)
    .map((unit) => `${shown(unit.coverage_id)} (${unit.status})`);
  const more = open.length > NAMED_UNITS ? ` and ${open.length - NAMED_UNITS} more` : "";
  return `the coverage ledger leaves ${open.length} coverage unit(s) unfinished: ${named.join(", ")}${more}`;
}

/**
 * Why the run that wrote a `findings.json` is not a complete audit, or null when it says it is.
 * Each argument is the file's text, or undefined when the file is absent or unreadable. The
 * ledger cannot be mapped to findings or targets, so an unfinished unit fails the whole run.
 */
export function cloudflareRunFailure(metadata?: string, ledger?: string): string | null {
  const problem = metadataProblem(metadata) ?? ledgerProblem(ledger);
  return problem ? `Cloudflare audit run is not complete: ${problem}` : null;
}
