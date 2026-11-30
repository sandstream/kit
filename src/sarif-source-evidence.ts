import { z } from "zod";
import { sanitizeDisplayText } from "./display-text.js";
import { findingEvidenceSchema, type FindingEvidence } from "./finding-evidence.js";

export type SourceEvidence =
  | { status: "located"; locations: [FindingEvidence, ...FindingEvidence[]] }
  | { status: "missing" | "invalid" };

const safeText = z.string().refine((text) => text.length > 0 && sanitizeDisplayText(text) === text);
const locationSchema = findingEvidenceSchema.extend({ file: safeText, pattern: safeText });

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

function artifactUri(location: unknown, artifacts: unknown): unknown {
  const artifact = indexedSarifEntry(artifacts, field(location, "index"));
  return field(location, "uri") ?? field(field(artifact, "location"), "uri");
}

/** Preserve report-relative URIs. Import never resolves or opens an artifact. */
export function sarifSourceEvidence(
  positions: unknown,
  artifacts: unknown,
  pattern: unknown,
): SourceEvidence {
  if (positions === undefined) return { status: "missing" };
  if (!Array.isArray(positions)) return { status: "invalid" };

  let invalid = false;
  const locations: FindingEvidence[] = [];
  for (const position of positions) {
    if (!isRecord(position)) {
      invalid = true;
      continue;
    }
    const physical = field(position, "physicalLocation");
    if (physical === undefined) continue;
    const artifact = field(physical, "artifactLocation");
    const region = field(physical, "region");
    if ([physical, artifact, region].some(malformedRecord)) {
      invalid = true;
      continue;
    }
    const index = field(artifact, "index");
    const line = field(region, "startLine");
    const file = artifactUri(artifact, artifacts);
    const coordinate = { file, line, pattern };
    const parsed = locationSchema.safeParse(coordinate);
    if (parsed.success) locations.push(parsed.data);
    else if (
      (index !== undefined && index !== -1 && file === undefined) ||
      parsed.error.issues.some(({ path }) => {
        return coordinate[path[0] as keyof typeof coordinate] !== undefined;
      })
    )
      invalid = true;
  }
  const [first, ...rest] = locations;
  if (first) return { status: "located", locations: [first, ...rest] };
  return { status: invalid ? "invalid" : "missing" };
}

export function mergeSourceEvidence(
  before: SourceEvidence | undefined,
  after: SourceEvidence,
): SourceEvidence {
  if (before?.status !== "located") {
    return before?.status === "invalid" && after.status === "missing" ? before : after;
  }
  if (after.status !== "located") return before;
  const locations = [...before.locations, ...after.locations];
  const key = ({ file, line, pattern }: FindingEvidence) => JSON.stringify([file, line, pattern]);
  const unique = new Map(locations.map((location) => [key(location), location]));
  return { status: "located", locations: [before.locations[0], ...[...unique.values()].slice(1)] };
}
