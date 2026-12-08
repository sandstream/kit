import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedPositionSchema,
  type ReportedLocation,
  type SourceEvidence,
} from "./reported-source-evidence.js";

export const SARIF_SOURCE_PATTERN_PROPERTY = "sandstreamKit/sourcePattern";
export const SARIF_REPORTED_SOURCES_PROPERTY = "sandstreamKit/reportedSources";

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

function readReportedSources(value: unknown): SourceEvidence[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return [{ status: "invalid" }];
  return value.map((entry) =>
    isRecord(entry) && (entry.file !== undefined || entry.pattern !== undefined)
      ? reportedFindingLabels(entry.file, entry.pattern)
      : { status: "invalid" },
  );
}

function coordinateEvidence(file: unknown, line: unknown, pattern: unknown): SourceEvidence {
  if (file !== undefined && line === undefined) return reportedFindingLabels(file, pattern);
  const coordinate = pattern === undefined ? { file, line } : { file, line, pattern };
  const parsed = reportedPositionSchema.safeParse(coordinate);
  if (parsed.success) return { status: "located", locations: [parsed.data] };
  const malformed = parsed.error.issues.some(({ path }) => {
    return coordinate[path[0] as keyof typeof coordinate] !== undefined;
  });
  return { status: malformed ? "invalid" : "missing" };
}

function readSarifPosition(
  position: unknown,
  artifacts: unknown,
  fallbackPattern: unknown,
): { evidence: SourceEvidence; invalidArtifact?: boolean } {
  if (!isRecord(position)) return { evidence: { status: "invalid" } };
  const physical = field(position, "physicalLocation");
  if (physical === undefined) return { evidence: { status: "missing" } };
  const artifact = field(physical, "artifactLocation");
  const region = field(physical, "region");
  if ([physical, artifact, region].some(malformedRecord)) {
    return { evidence: { status: "invalid" } };
  }
  const source = sourceArtifact(artifact, artifacts);
  const explicitPattern = field(field(position, "properties"), SARIF_SOURCE_PATTERN_PROPERTY);
  const pattern = explicitPattern === undefined ? fallbackPattern : explicitPattern;
  return {
    evidence: coordinateEvidence(source.file, field(region, "startLine"), pattern),
    invalidArtifact: source.malformed,
  };
}

/** Preserve report-relative URIs. Import never resolves or opens an artifact. */
export function sarifSourceEvidence(
  positions: unknown,
  artifacts: unknown,
  fallbackPattern: unknown,
  reportedSources?: unknown,
): { evidence: SourceEvidence; malformed: boolean } {
  const unlocated: SourceEvidence[] = [];
  const locations: ReportedLocation[] = [];
  let invalidArtifact = false;
  if (positions !== undefined && !Array.isArray(positions)) unlocated.push({ status: "invalid" });
  for (const position of Array.isArray(positions) ? positions : []) {
    const source = readSarifPosition(position, artifacts, fallbackPattern);
    invalidArtifact ||= source.invalidArtifact === true;
    if (source.evidence.status === "located") locations.push(...source.evidence.locations);
    else unlocated.push(source.evidence);
  }
  const labels = collectSourceEvidence(unlocated.concat(readReportedSources(reportedSources)));
  const malformed = invalidArtifact || labels.status === "invalid";
  const reported = labels.reported ? { reported: labels.reported } : {};
  const [first, ...rest] = locations;
  const evidence: SourceEvidence = first
    ? { status: "located", locations: [first, ...rest], ...reported }
    : { status: malformed ? "invalid" : "missing", ...reported };
  return { evidence, malformed };
}

export function firstReportedSarifFile(evidence: SourceEvidence): string | undefined {
  return evidence.reported?.find(({ file }) => file !== undefined)?.file;
}
