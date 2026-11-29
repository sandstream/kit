import type { FindingEvidence } from "./finding-evidence.js";
import {
  collectSourceEvidence,
  readReportedFindingLabels,
  reportedFindingLabels,
  reportedLocationSchema,
  type SourceEvidence,
} from "./reported-source-evidence.js";

export const SARIF_SOURCE_PATTERN_PROPERTY = "sandstreamKit/sourcePattern";
export const SARIF_REPORTED_SOURCES_PROPERTY = "sandstreamKit/reportedSources";
export const SARIF_FINDING_SOURCES_PROPERTY = "sandstreamKit/findingSources";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function field(value: unknown, name: string): unknown {
  return isRecord(value) ? value[name] : undefined;
}

function malformedRecord(value: unknown): boolean {
  return value !== undefined && !isRecord(value);
}

export function indexedSarifEntry(entries: unknown, index: unknown): unknown {
  return Array.isArray(entries) &&
    typeof index === "number" &&
    Number.isSafeInteger(index) &&
    index >= 0 &&
    index < entries.length
    ? entries[index]
    : undefined;
}

function sourceArtifact(location: unknown, artifacts: unknown) {
  const index = field(location, "index");
  const artifact = indexedSarifEntry(artifacts, index);
  const file = field(location, "uri") ?? field(field(artifact, "location"), "uri");
  return {
    file,
    malformed: index !== undefined && index !== -1 && (!isRecord(artifact) || file === undefined),
  };
}

function coordinateEvidence(coordinate: {
  file: unknown;
  line: unknown;
  pattern: unknown;
}): SourceEvidence {
  const { file, line, pattern } = coordinate;
  if (line === undefined) return reportedFindingLabels(file, pattern);
  const parsed = reportedLocationSchema.safeParse(coordinate);
  if (parsed.success) return { status: "located", locations: [parsed.data] };
  const invalid = parsed.error.issues.some(({ path }) => {
    return coordinate[path[0] as keyof typeof coordinate] !== undefined;
  });
  const labels = reportedFindingLabels(file, pattern);
  return invalid ? { ...labels, status: "invalid" } : labels;
}

function readSarifPosition(
  position: unknown,
  artifacts: unknown,
  fallbackPattern: unknown,
  includeLines: boolean,
): { evidence: SourceEvidence; invalidArtifact?: boolean } {
  if (!isRecord(position)) return { evidence: { status: "invalid" } };
  const sourcePattern = field(field(position, "properties"), SARIF_SOURCE_PATTERN_PROPERTY);
  const physical = field(position, "physicalLocation");
  if (physical === undefined) {
    return { evidence: reportedFindingLabels(undefined, sourcePattern) };
  }
  const artifact = field(physical, "artifactLocation");
  const region = field(physical, "region");
  const source = sourceArtifact(artifact, artifacts);
  const pattern = sourcePattern === undefined ? fallbackPattern : sourcePattern;
  if ([physical, artifact, region].some(malformedRecord)) {
    const labels = reportedFindingLabels(source.file, pattern);
    return { evidence: { ...labels, status: "invalid" } };
  }
  return {
    evidence: coordinateEvidence({
      file: !includeLines && source.file === "" ? undefined : source.file,
      line: includeLines ? field(region, "startLine") : undefined,
      pattern,
    }),
    invalidArtifact: source.malformed,
  };
}

function sarifLocationLabels(
  unlocated: SourceEvidence[],
  haveLocations: boolean,
  reported: unknown,
  fallbackPattern: unknown,
): SourceEvidence {
  const labels = collectSourceEvidence(unlocated.concat(readReportedFindingLabels(reported)));
  // An explicit empty list means the exporter found no source labels for this result.
  const noReportedLabels = Array.isArray(reported) && reported.length === 0;
  return haveLocations || labels.reported?.length || noReportedLabels
    ? labels
    : collectSourceEvidence([labels, reportedFindingLabels(undefined, fallbackPattern)]);
}

/** Preserve report-relative URIs. Import never resolves or opens an artifact. */
export function sarifSourceEvidence(
  positions: unknown,
  artifacts: unknown,
  fallbackPattern: unknown,
  reportedSources?: unknown,
  includeLines = true,
): { evidence: SourceEvidence; malformed: boolean } {
  const unlocated: SourceEvidence[] = [];
  const locations: FindingEvidence[] = [];
  let invalidArtifact = false;
  if (positions !== undefined && !Array.isArray(positions)) unlocated.push({ status: "invalid" });
  for (const position of Array.isArray(positions) ? positions : []) {
    const source = readSarifPosition(position, artifacts, fallbackPattern, includeLines);
    invalidArtifact ||= source.invalidArtifact === true;
    if (source.evidence.status === "located") locations.push(...source.evidence.locations);
    else unlocated.push(source.evidence);
  }
  const labels = sarifLocationLabels(
    unlocated,
    locations.length > 0,
    reportedSources,
    fallbackPattern,
  );
  const malformed = invalidArtifact || labels.status === "invalid";
  const [first, ...rest] = locations;
  const evidence: SourceEvidence = first
    ? { ...labels, status: "located", locations: [first, ...rest] }
    : { ...labels, status: malformed ? "invalid" : "missing" };
  return { evidence, malformed };
}

export function firstReportedSarifFile(evidence: SourceEvidence): string | undefined {
  return evidence.reported?.find(({ file }) => file !== undefined)?.file;
}
