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

function checkedSource(source?: SourceEvidence): SourceEvidence | undefined {
  if (source?.status !== "located") return source;
  if (reportedLocationsSchema.safeParse(source.locations).success) return source;
  const locations = (Array.isArray(source.locations) ? source.locations : []).flatMap(
    (location) => {
      const parsed = reportedLocationSchema.safeParse(location);
      return parsed.success ? [parsed.data] : [];
    },
  );
  const [first, ...rest] = locations;
  return first
    ? { ...source, locations: [first, ...rest] }
    : { status: "invalid", ...(source.reported ? { reported: source.reported } : {}) };
}

function checkedFinding(finding: FindingSource): FindingSource {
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
  if (evidence.status !== "missing" || archiveEvidence) return false;
  const labels = evidence.reported;
  if (!Array.isArray(labels) || labels.length === 0) return false;
  for (const label of labels) {
    const { file, pattern } = label ?? {};
    if (file === undefined && pattern === undefined) return false;
    if (reportedFindingLabels(file, pattern).status !== "missing") return false;
  }
  return true;
}

/** Reject unverified coordinates without losing the verdict, available sources or reported labels. */
export function checkFindingEvidence(row: SecurityCheckResult): SecurityCheckResult {
  const {
    expectedLocatedFindingCount,
    expectedArchiveFindingCount,
    expectedReportedFindingCount,
    ...result
  } = row;
  const sourceEvidence = checkedSource(row.sourceEvidence);
  let rejected = sourceEvidence !== row.sourceEvidence;
  const findingSources = row.findingSources?.map((finding) => {
    const checked = checkedFinding(finding);
    rejected ||= checked !== finding;
    return checked;
  });
  const declared = [
    expectedLocatedFindingCount,
    expectedArchiveFindingCount,
    expectedReportedFindingCount,
  ].some((count) => count !== undefined);
  if (declared) {
    rejected ||= !matchesExpectedFindings(
      findingSources,
      expectedLocatedFindingCount ?? 0,
      expectedArchiveFindingCount ?? 0,
      expectedReportedFindingCount ?? 0,
    );
  }
  if (!rejected) return declared ? result : row;

  return {
    ...result,
    status: result.status === "fail" ? "fail" : "warn",
    didNotRun: true,
    scanIncomplete: true,
    detail: `${result.detail}; scan incomplete: finding source evidence could not be verified`,
    ...(sourceEvidence ? { sourceEvidence } : {}),
    ...(findingSources ? { findingSources } : {}),
  };
}
