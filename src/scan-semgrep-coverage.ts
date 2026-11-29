import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ingestStrict } from "./adapters/ingest.js";
import { reportText, scannerRecord } from "./check-scanner-evidence.js";
import { collectSourceEvidence } from "./reported-source-evidence.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import {
  indexedSarifEntry,
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
} from "./sarif-source-evidence.js";
import {
  readSemgrepDocument,
  semgrepFindingLevel,
  semgrepPairedSource,
  semgrepPathKey,
} from "./semgrep-report.js";
import { semgrepReportedMark } from "./semgrep-reported-marks.js";
import { semgrepReasonKey, semgrepReasonTargetSchema } from "./semgrep-reason-evidence.js";
import {
  projectSemgrepSarifLocations,
  readSemgrepSarifPosition,
  semgrepPositionSpan,
  semgrepSarifProperties,
  type SemgrepSourcePosition,
} from "./semgrep-sarif-positions.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

const MAX_SARIF_BYTES = 64 * 1024 * 1024;
type Process = ScannerProcess & { didNotStart?: true };
type Run = (args: string[], cwd: string) => Promise<Process>;
type PartialEvidence = Extract<ScannerEvidence, { status: "partial" }>;
type Document = ReturnType<typeof readSemgrepDocument>;
type Report = Document["coverage"];
type RecordValue = Record<string, unknown>;
const levels = ["note", "warning", "error", "critical"] as const;
type Level = (typeof levels)[number];
const priority: Record<Level, number> = { note: 0, warning: 1, error: 2, critical: 3 };

function partial(
  reason: string,
  reportGap: PartialEvidence["reportGap"] = "partial",
): PartialEvidence {
  return { status: "partial", reportGap, reason };
}

type Match = SemgrepSourcePosition & {
  id: string;
  level: Level;
  marked: boolean;
  additional?: SemgrepSourcePosition[];
  reasonEligible?: boolean;
};

function nativeMatch(value: unknown, read: Document): Match | undefined {
  if (!scannerRecord(value) || !scannerRecord(value.extra)) return undefined;
  const { check_id: id, path, start, end } = value;
  const kind = semgrepFindingLevel(value);
  if (!reportText(id) || !reportText(path) || !kind) return undefined;
  const level =
    kind === "blocking"
      ? value.extra.severity === "CRITICAL"
        ? "critical"
        : "error"
      : kind === "warning"
        ? "warning"
        : "note";
  return {
    id,
    path: semgrepPathKey(path),
    ...semgrepPositionSpan(
      field(start, "line"),
      field(start, "col"),
      field(end, "line"),
      field(end, "col"),
    ),
    level,
    source: semgrepPairedSource(read, path, start, id),
    marked: value.extra.is_ignored === true,
  };
}

function field(row: unknown, key: string): unknown {
  return scannerRecord(row) ? row[key] : undefined;
}

function sarifLevel(result: RecordValue, rule: unknown): Level {
  const score =
    field(result.properties, "security-severity") ??
    field(field(rule, "properties"), "security-severity");
  const cvss = typeof score === "string" ? Number.parseFloat(score) : Number.NaN;
  if (!Number.isNaN(cvss))
    return cvss >= 9 ? "critical" : cvss >= 7 ? "error" : cvss >= 4 ? "warning" : "note";
  const level = result.level ?? field(field(rule, "defaultConfiguration"), "level");
  return level === "error" || level === "warning" ? level : "note";
}

function key({ id, path, line, column, endLine, endColumn }: Match): string {
  return JSON.stringify([id, path, line, column, endLine, endColumn]);
}

const fallbackSeverity = {
  critical: "critical",
  error: "high",
  warning: "medium",
  note: "low",
} as const;

function positions(match: Match): SemgrepSourcePosition[] {
  return [match, ...(match.additional ?? [])];
}

function sourceObservations(match: Match) {
  const sources = positions(match).map(({ source }) => source);
  return {
    all: collectSourceEvidence(sources),
    invalid: collectSourceEvidence(sources.filter(({ status }) => status === "invalid")),
  };
}

function provenanceProperties(match: Match) {
  const { all, invalid } = sourceObservations(match);
  return {
    ...(all.reported && { [SARIF_REPORTED_SOURCES_PROPERTY]: all.reported }),
    ...(invalid.status === "invalid" && {
      [SARIF_FINDING_SOURCES_PROPERTY]: [
        { severity: fallbackSeverity[match.level], evidence: invalid },
      ],
    }),
  };
}

function fallbackResult(match: Match) {
  return {
    ruleId: match.id,
    level: match.level === "critical" ? "error" : match.level,
    properties: {
      ...(match.level === "critical" && { "security-severity": "9.5" }),
      ...provenanceProperties(match),
    },
    message: { text: "Semgrep reported a rule finding" },
    locations: projectSemgrepSarifLocations(positions(match)),
  };
}

function scopeEvidence(
  { coverage, document }: ReturnType<typeof readSemgrepDocument>,
  rowCount: number,
): ScannerEvidence {
  const scanned = scannerRecord(document?.paths) ? document.paths.scanned : undefined;
  if (coverage.gap === "missing" && Array.isArray(scanned) && !scanned.length && rowCount === 0)
    return { status: "not-applicable", reason: "Semgrep reported no scanned files" };
  if (coverage.gap)
    return partial(
      coverage.note ?? "Semgrep did not produce complete native coverage",
      coverage.gap === "unavailable" ? "partial" : coverage.gap,
    );
  return { status: "complete", fileCount: coverage.scanned };
}

type RawRun = { data: RecordValue; rules: unknown; byId: Map<string, unknown>; rows: unknown[] };

function sarifRun(value: unknown): RawRun | undefined {
  if (!scannerRecord(value)) return undefined;
  const driver = field(value.tool, "driver");
  const name = field(driver, "name");
  if (typeof name !== "string" || !/^Semgrep(?:\s|$)/i.test(name)) return undefined;
  if (!Array.isArray(value.results)) return undefined;
  const rules = field(driver, "rules");
  const byId = new Map<string, unknown>();
  for (const rule of Array.isArray(rules) ? rules : []) {
    const id = field(rule, "id");
    if (reportText(id)) byId.set(id, rule);
  }
  return { data: value, rules, byId, rows: value.results };
}

function sarifRule(row: RecordValue, rules: unknown) {
  const indexed = field(indexedSarifEntry(rules, row.ruleIndex), "id");
  const direct = reportText(row.ruleId) ? row.ruleId : undefined;
  const byIndex = reportText(indexed) ? indexed : undefined;
  return {
    id: direct ?? byIndex ?? "",
    incomplete:
      (row.ruleIndex !== undefined && row.ruleIndex !== -1 && byIndex === undefined) ||
      (row.ruleId !== undefined && direct === undefined) ||
      (direct !== undefined && byIndex !== undefined && direct !== byIndex),
  };
}

function sarifMatch(row: RecordValue, run: RawRun, read: Document, marked: boolean): Match {
  const { id, incomplete } = sarifRule(row, run.rules);
  const [first, ...rest] = Array.isArray(row.locations) ? row.locations : [];
  const readPosition = (location: unknown) =>
    readSemgrepSarifPosition(location, run.data.artifacts, read, id);
  const primary = readPosition(first);
  return {
    ...primary,
    id,
    level: sarifLevel(row, run.byId.get(id)),
    marked,
    incomplete: primary.incomplete || incomplete,
    additional: rest.map(readPosition),
  };
}

const NON_FINDING_KINDS = new Set(["pass", "notApplicable", "informational"]);
const SUPPRESSION_KINDS = new Set(["inSource", "external"]);
const SUPPRESSION_STATES = new Set([undefined, "accepted", "underReview", "rejected"]);

function suppressionClaim(raw: unknown) {
  const entries = Array.isArray(raw) ? raw : [];
  const valid = entries.filter(
    (mark) =>
      SUPPRESSION_KINDS.has(String(field(mark, "kind"))) &&
      SUPPRESSION_STATES.has(field(mark, "status") as string | undefined),
  );
  return {
    marked: valid.length > 0,
    omitted: valid.some((entry) =>
      [undefined, "accepted"].includes(field(entry, "status") as string | undefined),
    ),
    malformed: raw !== undefined && (!Array.isArray(raw) || valid.length !== entries.length),
    reasonEligible:
      entries.length === 1 &&
      field(entries[0], "kind") === "inSource" &&
      [undefined, "accepted"].includes(field(entries[0], "status") as string | undefined),
  };
}

type IndexedNative = Map<string, Map<Level, Match[]>>;

function indexNative(matches: Match[]): IndexedNative {
  const byOccurrence: IndexedNative = new Map();
  for (const match of matches) {
    const identity = match.malformed ? `invalid:${key(match)}` : key(match);
    const byLevel = byOccurrence.get(identity) ?? new Map();
    const bucket = byLevel.get(match.level) ?? [];
    bucket.push(match);
    byLevel.set(match.level, bucket);
    byOccurrence.set(identity, byLevel);
  }
  return byOccurrence;
}

function consumeNative(raw: Match, native: IndexedNative): Match | undefined {
  // Matching incomplete observations avoids double counting. Scope still needs a valid location.
  if (!raw.id || !raw.path || raw.malformed) return undefined;
  const bucket = native.get(key(raw));
  if (!bucket) return undefined;
  const allowed = levels.slice(0, priority[raw.level] + 1).reverse();
  const greater = levels.slice(priority[raw.level] + 1);
  for (const level of [...allowed, ...greater]) {
    const match = bucket.get(level)?.pop();
    if (match) return match;
  }
  return undefined;
}

function pairedRow(raw: Match, native: Match | undefined): Match {
  const level = native && priority[native.level] > priority[raw.level] ? native.level : raw.level;
  const source =
    raw.source.status === "missing" && native?.source.status === "invalid"
      ? native.source
      : raw.source;
  return { ...raw, level, source, marked: raw.marked || native?.marked === true };
}

function normalizeResult(row: RecordValue, match: Match, properties: RecordValue): RecordValue {
  if (match.marked) return privateResult(row, match);
  const result = { ...row };
  delete result.suppressions;
  delete result.ruleIndex;
  if (match.id) result.ruleId = match.id;
  else delete result.ruleId;
  result.locations = projectSemgrepSarifLocations(positions(match));
  const normalizedProperties = { ...properties, ...provenanceProperties(match) };
  if (row.properties !== undefined || Object.keys(normalizedProperties).length)
    result.properties = normalizedProperties;
  return result;
}

function privateResult(row: RecordValue, match: Match): RecordValue {
  return {
    ...fallbackResult(match),
    ...(row.kind === "review" && { kind: "review" }),
    fingerprints: row.fingerprints,
    partialFingerprints: row.partialFingerprints,
  };
}

function recoveryResult(row: RecordValue, match: Match): RecordValue {
  const result = privateResult(row, match);
  const message = field(row.message, "text");
  if (!match.marked && typeof message === "string") result.message = { text: message };
  return result;
}

function elevateResult(result: RecordValue, match: Match): void {
  result.level = match.level === "critical" ? "error" : match.level;
  result.properties = {
    ...(scannerRecord(result.properties) && result.properties),
    "security-severity": match.level === "critical" ? "9.5" : match.level === "error" ? "8" : "5",
  };
}

function positionsComplete(match: Match): boolean {
  return positions(match).every(
    ({ source, malformed, incomplete }) => source.status === "located" && !malformed && !incomplete,
  );
}

function matchSarifResult(row: unknown, run: RawRun, read: Document, native: IndexedNative) {
  if (!scannerRecord(row)) return { complete: false };
  const claim = suppressionClaim(row.suppressions);
  const activeKind = !NON_FINDING_KINDS.has(String(row.kind));
  if (!activeKind && !claim.marked) return { complete: false, row };
  const raw = sarifMatch(row, run, read, claim.marked);
  if (!raw.id && !raw.path) return { complete: false };
  const partner = consumeNative(raw, native);
  const match = pairedRow(raw, partner);
  const { properties, incomplete } = semgrepSarifProperties(row.properties);
  const result = normalizeResult(row, match, properties);
  const downgraded = match.level !== raw.level;
  if (downgraded) elevateResult(result, match);
  const complete =
    !claim.malformed &&
    activeKind &&
    !downgraded &&
    !incomplete &&
    positionsComplete(match) &&
    (!!partner || claim.omitted);
  match.reasonEligible = complete && claim.reasonEligible;
  return { complete, row: result, match, recovery: recoveryResult(row, match) };
}

function normalizeSarif(read: Document, raw: string, matches: Match[]) {
  const decoded = parseJsonObject(Buffer.from(raw), MAX_SARIF_BYTES);
  const log = "value" in decoded ? decoded.value : undefined;
  const rawRuns = log?.version === "2.1.0" && Array.isArray(log.runs) ? log.runs : [];
  const indexed = indexNative(matches);
  const runs: RecordValue[] = [];
  const recovered: RecordValue[] = [];
  const paired: Match[] = [];
  let complete = rawRuns.length > 0;
  for (const rawRun of rawRuns) {
    const run = sarifRun(rawRun);
    if (!run) {
      complete = false;
      continue;
    }
    const results = run.rows.map((row) => matchSarifResult(row, run, read, indexed));
    runs.push({ ...run.data, results: results.flatMap(({ row }) => (row ? [row] : [])) });
    recovered.push({
      tool: { driver: { name: field(field(run.data.tool, "driver"), "name") } },
      results: results.flatMap(({ recovery }) => (recovery ? [recovery] : [])),
    });
    for (const result of results) {
      if (result.match) paired.push(result.match);
      complete &&= result.complete;
    }
  }
  const onlyNative = [...indexed.values()].flatMap((bucket) => [...bucket.values()].flat());
  if (onlyNative.length) {
    const run = { tool: { driver: { name: "Semgrep" } }, results: onlyNative.map(fallbackResult) };
    runs.push(run);
    recovered.push(run);
  }
  return {
    runs,
    recovered,
    matches: paired.concat(onlyNative),
    complete: complete && !onlyNative.length,
  };
}

function combinedReport(
  coverage: Report,
  matches: Match[],
  gap: PartialEvidence | undefined,
): Report {
  const findings = matches.filter(({ level }) => level !== "note");
  return {
    ...coverage,
    ...(gap && !coverage.gap && { gap: "partial", note: gap.reason }),
    count: findings.length,
    blocking: findings.some(({ level }) => level !== "warning"),
    findingSources: findings.flatMap(findingSources),
  };
}

function findingSources(match: Match) {
  const { all, invalid } = sourceObservations(match);
  const severity = fallbackSeverity[match.level];
  const located = { severity, evidence: all };
  return all.status === "located" && invalid.status === "invalid"
    ? [located, { severity, evidence: invalid }]
    : [located];
}

function reportedMark({ id, source }: Match) {
  const position = source.status === "located" ? source.locations[0] : undefined;
  const file = position?.file ?? source.reported?.find((label) => label.file)?.file;
  return semgrepReportedMark(file, position?.line, id);
}

function retainedCount(checked: ReturnType<typeof ingestStrict>): number {
  if (!checked.ok) return 0;
  return checked.findings.reduce((count, finding) => {
    const occurrences = "occurrences" in finding ? finding.occurrences : undefined;
    return count + (typeof occurrences === "number" ? occurrences : 1);
  }, 0);
}

function reasonTarget(match: Match) {
  const file = match.source.status === "located" ? match.source.locations[0].file : undefined;
  const { id, line, column, endLine, endColumn } = match;
  const target = semgrepReasonTargetSchema.safeParse({
    file,
    rule: id,
    line,
    column,
    endLine,
    endColumn,
  });
  return target.success ? target.data : undefined;
}

function markCandidates(matches: Match[]) {
  if (!matches.some(({ marked }) => marked)) return [];
  const counts = new Map<string, number>();
  const observations = matches.map((match) => {
    const target = reasonTarget(match);
    if (target) {
      const identity = semgrepReasonKey(target);
      counts.set(identity, (counts.get(identity) ?? 0) + 1);
    }
    return { match, target };
  });
  return observations
    .filter(({ match }) => match.marked)
    .map(({ match, target }) => ({
      mark: reportedMark(match),
      target:
        match.reasonEligible && target && counts.get(semgrepReasonKey(target)) === 1
          ? target
          : undefined,
    }));
}

type PairedSemgrepOutput = {
  sarif: string;
  report: Report;
  evidence: ScannerEvidence;
  markCandidates: ReturnType<typeof markCandidates>;
  tested?: string[];
};

export function pairedSemgrepOutput(
  root: string,
  native: string,
  sarif: string,
): PairedSemgrepOutput {
  const read = readSemgrepDocument(native, root);
  const rows = Array.isArray(read.document?.results) ? read.document.results : [];
  const nativeMatches = rows
    .map((row) => nativeMatch(row, read))
    .filter((row) => row !== undefined);
  const normalized = normalizeSarif(read, sarif, nativeMatches);
  const output = JSON.stringify({ version: "2.1.0", runs: normalized.runs });
  const checked = ingestStrict("sarif", output);
  const { matches } = normalized;
  const lostFindings = retainedCount(checked) < matches.length;
  const gap =
    !lostFindings && normalized.complete && checked.ok && !checked.coverage
      ? undefined
      : partial("Semgrep SARIF coverage was incomplete");
  const nativeEvidence = scopeEvidence(read, matches.length);
  const tested = field(read.document?.paths, "scanned");
  return {
    sarif: lostFindings ? JSON.stringify({ version: "2.1.0", runs: normalized.recovered }) : output,
    evidence: nativeEvidence.status === "partial" ? nativeEvidence : (gap ?? nativeEvidence),
    report: combinedReport(read.coverage, matches, gap),
    markCandidates: markCandidates(matches),
    tested:
      Array.isArray(tested) && tested.every(reportText) ? tested.map(semgrepPathKey) : undefined,
  };
}

function readSarif(path: string): string {
  try {
    const bytes = readRegularFileBytesIfPresent(path, MAX_SARIF_BYTES);
    return bytes ? new TextDecoder("utf-8", { fatal: true }).decode(bytes) : "";
  } catch {
    return "";
  }
}

function removeWorkspace(path: string): boolean {
  try {
    rmSync(path, { recursive: true, force: true, maxRetries: 3 });
    return true;
  } catch {
    return false;
  }
}

type Collection = { process: Process; report: Report; sarif: string; evidence: ScannerEvidence };

function collectionFailure(reason: string): Collection {
  return {
    process: {
      ok: false,
      stdout: "",
      stderr: reason,
      didNotStart: true,
      noNumericExitStatus: true,
    },
    report: { count: 0, scanned: 0, blocking: false, gap: "unavailable", note: reason },
    sarif: "",
    evidence: partial(reason),
  };
}

export async function collectSemgrepReports(
  cwd: string,
  args: string[],
  run: Run,
): Promise<Collection> {
  let root: string;
  let work: string;
  try {
    root = realpathSync(cwd);
    work = mkdtempSync(join(tmpdir(), "kit-semgrep-report-"));
  } catch {
    return collectionFailure("Unable to prepare Semgrep report workspace");
  }
  let output: Collection;
  let removed: boolean;
  try {
    const path = join(work, "report.sarif");
    writeFileSync(path, "", { flag: "wx", mode: 0o600 });
    const process = await run([...args, "--sarif-output", path], root);
    const {
      markCandidates,
      tested: _tested,
      ...paired
    } = pairedSemgrepOutput(root, process.stdout, readSarif(path));
    const reportedMarks = markCandidates.length
      ? await annotateReportedMarks(
          root,
          args,
          markCandidates,
          process.ok &&
            !process.timedOut &&
            !process.truncated &&
            paired.evidence.status === "complete",
        )
      : [];
    output = {
      ...paired,
      process: { ...process, ...(reportedMarks.length && { reportedMarks }) },
    };
  } catch {
    output = collectionFailure("Unable to collect Semgrep reports");
  } finally {
    removed = removeWorkspace(work);
  }
  if (removed) return output;
  const evidence = partial("Semgrep report workspace cleanup failed");
  return {
    ...output,
    evidence,
    report: { ...output.report, gap: "partial", note: evidence.reason },
  };
}

async function annotateReportedMarks(
  root: string,
  args: string[],
  marks: ReturnType<typeof markCandidates>,
  ready: boolean,
) {
  return import("./semgrep-reason-recheck.js")
    .then(({ attachSemgrepReasons }) => attachSemgrepReasons(root, args, marks, ready))
    .catch(() => marks.map(({ mark }) => mark));
}

export async function runSemgrepWithCoverage(
  cwd: string,
  args: string[],
  run: Run,
): Promise<ScannerProcess> {
  const { process, sarif, evidence } = await collectSemgrepReports(cwd, args, run);
  return { ...process, stdout: sarif, evidence };
}
