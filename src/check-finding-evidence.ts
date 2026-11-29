import { hasCompleteEmptyContradiction } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import type { BuildHit } from "./scan-build.js";
import {
  reportedArchiveEvidenceSchema,
  reportedFindingLabels,
  reportedLocationSchema,
  reportedLocationsSchema,
  reportedSourceEvidence,
  reportedSourcePosition,
  type FindingSource,
  type SourceEvidence,
} from "./reported-source-evidence.js";

export function manifestFindingSources(
  text: string,
  groups: readonly { section: string; keys: readonly string[]; pattern: string }[],
): FindingSource[] {
  const lines = locateJsonPropertyLines(
    text,
    groups.map(({ section }) => section),
  );
  return groups.flatMap(({ section, keys, pattern }) => {
    const positions = lines?.get(section);
    return keys.map((key) => {
      const line = positions?.get(key);
      return {
        evidence:
          line === undefined
            ? reportedFindingLabels("package.json", pattern)
            : reportedSourcePosition("package.json", line, pattern),
      };
    });
  });
}

export function bundleFindingEvidence(hits: BuildHit[]): Partial<SecurityCheckResult> {
  if (!hits.length) return {};
  let lines = 0;
  let archives = 0;
  const findingSources = hits.flatMap(({ findings }) =>
    findings.map(({ evidence }) => {
      const severity = "critical" as const;
      if ("byteOffset" in evidence) {
        archives++;
        return {
          severity,
          evidence: reportedFindingLabels(evidence.file, evidence.pattern),
          archiveEvidence: evidence,
        };
      }
      lines++;
      return { severity, evidence: reportedSourceEvidence(evidence) };
    }),
  );
  return {
    hasFindings: true,
    expectedLocatedFindingCount: lines,
    expectedArchiveFindingCount: archives,
    findingSources,
  };
}

function checkedLabels(value: unknown): { labels?: SourceEvidence["reported"]; rejected: boolean } {
  if (value === undefined) return { rejected: false };
  if (!Array.isArray(value) || value.length === 0) return { rejected: true };

  const labels: NonNullable<SourceEvidence["reported"]> = [];
  let rejected = false;
  const candidates: unknown[] = value;
  for (const label of candidates) {
    if (!label || typeof label !== "object" || Array.isArray(label)) {
      rejected = true;
      continue;
    }
    const file = "file" in label ? label.file : undefined;
    const pattern = "pattern" in label ? label.pattern : undefined;
    const checked = reportedFindingLabels(file, pattern);
    if (checked.reported) labels.push(...checked.reported);
    if (
      checked.status === "invalid" ||
      !checked.reported ||
      Object.keys(label).some((key) => key !== "file" && key !== "pattern")
    ) {
      rejected = true;
    }
  }
  return { labels, rejected };
}

function checkedSource(source?: SourceEvidence): SourceEvidence | undefined {
  if (source === undefined) return undefined;
  if (!source || typeof source !== "object") return { status: "invalid" };

  const { labels, rejected } = checkedLabels(source.reported);
  const reported = labels?.length ? { reported: labels } : {};
  const invalid = { status: "invalid" as const, ...reported };
  if (source.status !== "located") {
    const unlocated = source.status === "missing" || source.status === "invalid";
    return unlocated && !rejected ? source : invalid;
  }

  const checked = reportedLocationsSchema.safeParse(source.locations);
  if (checked.success) {
    return rejected ? { status: "located", locations: checked.data, ...reported } : source;
  }
  const locations = (Array.isArray(source.locations) ? source.locations : []).flatMap(
    (location) => {
      const parsed = reportedLocationSchema.safeParse(location);
      return parsed.success ? [parsed.data] : [];
    },
  );
  const [first, ...rest] = locations;
  return first ? { status: "located", locations: [first, ...rest], ...reported } : invalid;
}

function checkedFinding(finding: FindingSource): FindingSource {
  if (!finding || typeof finding !== "object" || Array.isArray(finding)) {
    return { evidence: { status: "invalid" } };
  }
  const evidence = checkedSource(finding.evidence) ?? { status: "invalid" as const };
  const { archiveEvidence, ...rest } = finding;
  if (
    archiveEvidence !== undefined &&
    !reportedArchiveEvidenceSchema.safeParse(archiveEvidence).success
  ) {
    return { ...rest, evidence };
  }
  return evidence === finding.evidence ? finding : { ...finding, evidence };
}

function checkedFindings(sources: FindingSource[] | undefined): {
  findingSources?: FindingSource[];
  rejected: boolean;
} {
  if (sources === undefined) return { rejected: false };
  if (!Array.isArray(sources)) return { rejected: true };
  const findingSources = sources.map(checkedFinding);
  return { findingSources, rejected: findingSources.some((finding, i) => finding !== sources[i]) };
}

function matchesExpectedFindings(
  sources: FindingSource[] | undefined,
  lines: number,
  bytes: number,
  reported: number,
): boolean {
  if (![lines, bytes, reported].every((count) => Number.isSafeInteger(count) && count >= 0))
    return false;
  const total = lines + bytes + reported;
  if (total === 0 || sources?.length !== total) return false;
  return (
    sources.filter(({ evidence }) => evidence.status === "located").length === lines &&
    sources.filter(
      ({ evidence, archiveEvidence }) => evidence.status !== "located" && archiveEvidence,
    ).length === bytes &&
    sources.filter(hasOnlyReportedLabels).length === reported
  );
}

function hasOnlyReportedLabels({ evidence, archiveEvidence }: FindingSource): boolean {
  return evidence.status === "missing" && !archiveEvidence && Boolean(evidence.reported?.length);
}

function usableSource(source?: SourceEvidence): boolean {
  return (
    source?.status === "located" ||
    (source?.status === "missing" && Boolean(source.reported?.length))
  );
}

function hasRequiredFindingEvidence(
  sources: FindingSource[] | undefined,
  rowSource: SourceEvidence | undefined,
  marked: boolean | undefined,
): boolean {
  if (sources?.length) {
    return sources.every(
      ({ evidence, archiveEvidence }) => archiveEvidence || usableSource(evidence),
    );
  }
  return !marked || usableSource(rowSource);
}

const INCOMPLETE_SOURCE_NOTE = "; scan incomplete: finding source evidence could not be verified";
const INCOMPLETE_COVERAGE_NOTE = "; scan incomplete: reported findings contradict empty coverage";

function incompleteFindingEvidence(row: SecurityCheckResult, note: string): SecurityCheckResult {
  const complete = row.evidenceStatus === "complete" || row.evidenceStatus === "complete-empty";
  return {
    ...row,
    status: row.status === "fail" ? "fail" : "warn",
    didNotRun: true,
    scanIncomplete: true,
    ...(complete ? { evidenceStatus: "partial" as const } : {}),
    detail: row.detail.endsWith(note) ? row.detail : row.detail + note,
  };
}

/** Reject unverified coordinates without losing the verdict, available sources or reported labels. */
export function checkFindingEvidence(row: SecurityCheckResult): SecurityCheckResult {
  const {
    expectedLocatedFindingCount,
    expectedArchiveFindingCount,
    expectedReportedFindingCount,
    findingSources: originalFindings,
    sourceEvidence: originalEvidence,
    ...result
  } = row;
  const sourceEvidence = checkedSource(originalEvidence);
  const checked = checkedFindings(originalFindings);
  const { findingSources } = checked;
  const contradictory = hasCompleteEmptyContradiction(
    row.evidenceStatus,
    row.hasFindings || usableSource(sourceEvidence),
    findingSources,
  );
  let rejected =
    checked.rejected ||
    sourceEvidence !== originalEvidence ||
    !hasRequiredFindingEvidence(findingSources, sourceEvidence, row.hasFindings);
  const expectedCounts = [
    expectedLocatedFindingCount,
    expectedArchiveFindingCount,
    expectedReportedFindingCount,
  ];
  const declared = expectedCounts.some((count) => count !== undefined);
  if (declared) {
    const [lines, bytes, reported] = expectedCounts.map((count) => count ?? 0);
    rejected ||= !matchesExpectedFindings(findingSources, lines, bytes, reported);
  }
  if (!rejected && !contradictory && !declared) return row;
  const projected = {
    ...result,
    ...(sourceEvidence ? { sourceEvidence } : {}),
    ...(findingSources ? { findingSources } : {}),
  };
  if (rejected) return incompleteFindingEvidence(projected, INCOMPLETE_SOURCE_NOTE);
  if (contradictory) return incompleteFindingEvidence(projected, INCOMPLETE_COVERAGE_NOTE);
  return projected;
}
