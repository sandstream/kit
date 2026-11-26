import type { SecurityCheckResult } from "./check-security.js";
import {
  reportedArchiveEvidenceSchema,
  reportedLocationSchema,
  reportedLocationsSchema,
  type FindingSource,
  type SourceEvidence,
} from "./reported-source-evidence.js";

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
): boolean {
  if (!Number.isSafeInteger(lines) || lines < 0 || !Number.isSafeInteger(bytes) || bytes < 0)
    return false;
  const total = lines + bytes;
  if (total === 0 || sources?.length !== total) return false;
  return (
    sources.filter(({ evidence }) => evidence.status === "located").length === lines &&
    sources.filter(
      ({ evidence, archiveEvidence }) => evidence.status !== "located" && archiveEvidence,
    ).length === bytes
  );
}

/** Reject unverified coordinates without losing the verdict, available sources or reported labels. */
export function checkFindingEvidence(row: SecurityCheckResult): SecurityCheckResult {
  const { expectedLocatedFindingCount, expectedArchiveFindingCount, ...result } = row;
  const sourceEvidence = checkedSource(row.sourceEvidence);
  let rejected = sourceEvidence !== row.sourceEvidence;
  const findingSources = row.findingSources?.map((finding) => {
    const checked = checkedFinding(finding);
    rejected ||= checked !== finding;
    return checked;
  });
  const declared =
    expectedLocatedFindingCount !== undefined || expectedArchiveFindingCount !== undefined;
  if (declared) {
    rejected ||= !matchesExpectedFindings(
      findingSources,
      expectedLocatedFindingCount ?? 0,
      expectedArchiveFindingCount ?? 0,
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
