import type { SecurityCheckResult } from "./security-types.js";
import { locateSecretMatches } from "./finding-evidence.js";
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
import { findSecretMatches } from "./utils/redactSecrets.js";
import { onlyBrowserLiterals } from "./agent-skill-literals.js";

/** What a secret row says, and where a match only shaped like a documentation example warns. */
export interface AgentConfigSecretOpts {
  name: string;
  surface: string;
  suggestion: string;
  /**
   * When every match has one of these labels, the row is a warning: in a file someone else
   * publishes (a plugin), "a name, then a value" is most often a documentation or test example.
   */
  exampleLabels?: ReadonlySet<string>;
  exampleSuggestion?: string;
  userSkill?: boolean;
}

/** Keep one source per match from the same text used for detection. */
export function agentConfigSecretRow(
  file: string,
  text: string,
  { name, surface, suggestion, exampleLabels, exampleSuggestion, userSkill }: AgentConfigSecretOpts,
): SecurityCheckResult | undefined {
  const matches = findSecretMatches(text);
  if (!matches.length) return undefined;
  const located = locateSecretMatches(file, text, matches);
  const kinds = [...new Set(matches.map(({ label }) => label))].join(", ");
  const example =
    exampleLabels !== undefined && matches.every(({ label }) => exampleLabels.has(label));
  const browser = userSkill && onlyBrowserLiterals(file, text, matches);
  const severity = example || browser ? "medium" : "critical";
  const where = `First match at line ${located[0].evidence.line}. Masked example ${matches[0].preview}.`;
  return {
    name,
    category: "secrets",
    status: example || browser ? "warn" : "fail",
    severity,
    detail: browser
      ? `${matches.length} secret-shaped value(s) (${kinds}) in browser code or examples in ${surface}. ${where}`
      : example
        ? `${matches.length} secret-shaped value(s) (${kinds}) in ${surface}, often a documentation or test example. ${where}`
        : `${matches.length} plaintext secret(s) (${kinds}) in ${surface}. ${where}`,
    suggestion: browser
      ? "verify the browser option, storage name or URL expression at the reported location"
      : example
        ? (exampleSuggestion ?? suggestion)
        : suggestion,
    hasFindings: true,
    expectedLocatedFindingCount: matches.length,
    findingSources: located.map(({ evidence }) => ({
      severity,
      evidence: reportedSourceEvidence(evidence),
    })),
  };
}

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

function checkedLabels(value: unknown): {
  labels: NonNullable<SourceEvidence["reported"]>;
  rejected: boolean;
} {
  const labels: NonNullable<SourceEvidence["reported"]> = [];
  if (value === undefined) return { labels, rejected: false };
  if (!Array.isArray(value) || value.length === 0) return { labels, rejected: true };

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
    rejected ||=
      checked.status === "invalid" ||
      !checked.reported ||
      Object.keys(label).some((key) => key !== "file" && key !== "pattern");
  }
  return { labels, rejected };
}

function checkedSource(source?: SourceEvidence): SourceEvidence | undefined {
  if (source === undefined) return undefined;
  if (!source || typeof source !== "object") return { status: "invalid" };

  const { labels, rejected } = checkedLabels(source.reported);
  const reported = labels.length ? { reported: labels } : {};
  const allowed =
    source.status === "located" ? ["status", "reported", "locations"] : ["status", "reported"];
  const clean = !rejected && Object.keys(source).every((key) => allowed.includes(key));
  const invalid = { status: "invalid" as const, ...reported };
  if (source.status !== "located") {
    const unlocated = source.status === "missing" || source.status === "invalid";
    return unlocated && clean ? source : invalid;
  }

  const locations = (Array.isArray(source.locations) ? source.locations : []).flatMap(
    (location) => {
      const parsed = reportedPositionSchema.safeParse(location);
      return parsed.success ? [parsed.data] : [];
    },
  );
  const [first, ...rest] = locations;
  if (!first) return invalid;
  return clean && locations.length === source.locations.length
    ? source
    : { status: "located", locations: [first, ...rest], ...reported };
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
  reported: number,
): boolean {
  if (![lines, archives, reported].every((count) => Number.isSafeInteger(count) && count >= 0))
    return false;
  const total = lines + archives + reported;
  if (total === 0 || sources?.length !== total) return false;
  const located = sources.filter(
    ({ evidence }) =>
      evidence.status === "located" &&
      evidence.locations.every(({ pattern }) => pattern !== undefined),
  );
  const archived = sources.filter(
    ({ evidence, archiveEvidence }) => evidence.status !== "located" && archiveEvidence,
  );
  return (
    located.length === lines &&
    archived.length === archives &&
    sources.filter(hasOnlyReportedLabels).length === reported
  );
}

function hasOnlyReportedLabels({ evidence, archiveEvidence }: FindingSource): boolean {
  return evidence.status === "missing" && !archiveEvidence && Boolean(evidence.reported?.length);
}

/** Reject unverified evidence without losing the verdict, available sources or reported labels. */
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
