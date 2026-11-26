import type { FindingEvidence } from "./finding-evidence.js";
import { reportedLocationSchema, type SourceEvidence } from "./reported-source-evidence.js";

export const SARIF_SOURCE_PATTERN_PROPERTY = "sandstreamKit/sourcePattern";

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

/** Preserve report-relative URIs. Import never resolves or opens an artifact. */
export function sarifSourceEvidence(
  positions: unknown,
  artifacts: unknown,
  fallbackPattern: unknown,
): { evidence: SourceEvidence; malformed: boolean } {
  if (positions === undefined) return { evidence: { status: "missing" }, malformed: false };
  if (!Array.isArray(positions)) return { evidence: { status: "invalid" }, malformed: true };

  let malformed = false;
  const locations: FindingEvidence[] = [];
  for (const position of positions) {
    if (!isRecord(position)) {
      malformed = true;
      continue;
    }
    const physical = field(position, "physicalLocation");
    if (physical === undefined) continue;
    const artifact = field(physical, "artifactLocation");
    const region = field(physical, "region");
    if ([physical, artifact, region].some(malformedRecord)) {
      malformed = true;
      continue;
    }
    const source = sourceArtifact(artifact, artifacts);
    malformed ||= source.malformed;
    const sourcePattern = field(field(position, "properties"), SARIF_SOURCE_PATTERN_PROPERTY);
    const coordinate = {
      file: source.file,
      line: field(region, "startLine"),
      pattern: sourcePattern === undefined ? fallbackPattern : sourcePattern,
    };
    const parsed = reportedLocationSchema.safeParse(coordinate);
    if (parsed.success) locations.push(parsed.data);
    else if (
      parsed.error.issues.some(({ path }) => {
        return coordinate[path[0] as keyof typeof coordinate] !== undefined;
      })
    )
      malformed = true;
  }
  const [first, ...rest] = locations;
  const evidence: SourceEvidence = first
    ? { status: "located", locations: [first, ...rest] }
    : { status: malformed ? "invalid" : "missing" };
  return { evidence, malformed };
}
