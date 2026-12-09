import type { SecurityCheckResult } from "./check-security.js";
import { reportedPositionSchema, type SourceEvidence } from "./reported-source-evidence.js";

function checkedSource(source?: SourceEvidence): SourceEvidence | undefined {
  if (source?.status !== "located") return source;
  const locations = (Array.isArray(source.locations) ? source.locations : []).flatMap(
    (location) => {
      const parsed = reportedPositionSchema.safeParse(location);
      return parsed.success ? [parsed.data] : [];
    },
  );
  const [first, ...rest] = locations;
  if (first && locations.length === source.locations.length) return source;
  return first
    ? { ...source, locations: [first, ...rest] }
    : { status: "invalid", ...(source.reported ? { reported: source.reported } : {}) };
}

/** Reject unverified coordinates without losing the verdict, available sources or reported labels. */
export function checkFindingEvidence(row: SecurityCheckResult): SecurityCheckResult {
  const { expectedLocatedFindingCount, ...result } = row;
  const sourceEvidence = checkedSource(row.sourceEvidence);
  let rejected = sourceEvidence !== row.sourceEvidence;
  const findingSources = row.findingSources?.map((finding) => {
    const evidence = checkedSource(finding.evidence) ?? { status: "invalid" as const };
    if (evidence === finding.evidence) return finding;
    rejected = true;
    return { ...finding, evidence };
  });
  if (expectedLocatedFindingCount !== undefined) {
    rejected ||= !(
      Number.isSafeInteger(expectedLocatedFindingCount) &&
      expectedLocatedFindingCount > 0 &&
      findingSources?.length === expectedLocatedFindingCount &&
      findingSources.every(
        ({ evidence }) =>
          evidence.status === "located" &&
          evidence.locations.every(({ pattern }) => pattern !== undefined),
      )
    );
  }
  if (!rejected) return expectedLocatedFindingCount === undefined ? row : result;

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
