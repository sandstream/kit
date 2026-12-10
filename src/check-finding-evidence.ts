import type { SecurityCheckResult } from "./security-types.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import type { BuildHit } from "./scan-build.js";
import {
  reportedArchiveEvidenceSchema,
  reportedFindingLabels,
  reportedPositionSchema,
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
  archives: number,
): boolean {
  if (!Number.isSafeInteger(lines) || lines < 0 || !Number.isSafeInteger(archives) || archives < 0)
    return false;
  const total = lines + archives;
  if (total === 0 || sources?.length !== total) return false;
  const located = sources.filter(
    ({ evidence }) =>
      evidence.status === "located" &&
      evidence.locations.every(({ pattern }) => pattern !== undefined),
  );
  const archived = sources.filter(
    ({ evidence, archiveEvidence }) => evidence.status !== "located" && archiveEvidence,
  );
  return located.length === lines && archived.length === archives;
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
