import { reportText, scannerRecord } from "./check-scanner-evidence.js";
import type { SourceEvidence } from "./reported-source-evidence.js";
import { indexedSarifEntry } from "./sarif-source-evidence.js";
import { semgrepPairedSource, semgrepPathKey, type readSemgrepDocument } from "./semgrep-report.js";

export type SemgrepLocation = {
  path: string;
  line?: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
  malformed?: boolean;
};

export type SemgrepSourcePosition = SemgrepLocation & {
  source: SourceEvidence;
  incomplete?: boolean;
};

function field(row: unknown, key: string): unknown {
  return scannerRecord(row) ? row[key] : undefined;
}

function coordinate(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

export function semgrepPositionSpan(
  startLine: unknown,
  startColumn: unknown,
  endLine: unknown,
  endColumn: unknown,
): Omit<SemgrepLocation, "path"> {
  return {
    line: coordinate(startLine),
    column: coordinate(startColumn),
    endLine: coordinate(endLine),
    endColumn: coordinate(endColumn),
    malformed: [startColumn, endLine, endColumn].some(
      (value) => value !== undefined && coordinate(value) === undefined,
    ),
  };
}

function localPath(uri: unknown): string | undefined {
  if (!reportText(uri)) return undefined;
  try {
    return semgrepPathKey(decodeURI(uri));
  } catch {
    return undefined;
  }
}

function artifactPath(artifact: unknown, artifacts: unknown) {
  const index = field(artifact, "index");
  const uri = field(artifact, "uri");
  const direct = localPath(uri);
  const indexed = localPath(field(field(indexedSarifEntry(artifacts, index), "location"), "uri"));
  return {
    path: direct ?? indexed ?? "",
    malformed:
      (index !== undefined && index !== -1 && indexed === undefined) ||
      (uri !== undefined && direct === undefined) ||
      (direct !== undefined && indexed !== undefined && direct !== indexed),
  };
}

export function semgrepSarifProperties(value: unknown) {
  if (!scannerRecord(value)) return { properties: {}, incomplete: value !== undefined };
  const entries = Object.entries(value);
  const kept = entries.filter(([key]) => !key.startsWith("sandstreamKit/"));
  return { properties: Object.fromEntries(kept), incomplete: kept.length !== entries.length };
}

export function readSemgrepSarifPosition(
  value: unknown,
  artifacts: unknown,
  read: ReturnType<typeof readSemgrepDocument>,
  rule: string,
): SemgrepSourcePosition {
  const physical = field(value, "physicalLocation");
  const region = field(physical, "region");
  const { path, malformed } = artifactPath(field(physical, "artifactLocation"), artifacts);
  const startLine = field(region, "startLine");
  const span = semgrepPositionSpan(
    startLine,
    field(region, "startColumn"),
    field(region, "endLine"),
    field(region, "endColumn"),
  );
  return {
    ...span,
    path,
    source: semgrepPairedSource(read, path, { line: startLine }, rule),
    incomplete: malformed || semgrepSarifProperties(field(value, "properties")).incomplete,
  };
}

function projectedPosition({ source, column, endLine, endColumn }: SemgrepSourcePosition) {
  const position = source.status === "located" ? source.locations[0] : undefined;
  const file = position?.file ?? source.reported?.find((label) => label.file)?.file;
  if (!file) return undefined;
  return {
    physicalLocation: {
      artifactLocation: { uri: file },
      ...(position && {
        region: { startLine: position.line, startColumn: column, endLine, endColumn },
      }),
    },
  };
}

export function projectSemgrepSarifLocations(positions: SemgrepSourcePosition[]) {
  const locations = new Map<string, NonNullable<ReturnType<typeof projectedPosition>>>();
  for (const observation of positions) {
    const position = projectedPosition(observation);
    if (!position) continue;
    const { artifactLocation, region } = position.physicalLocation;
    const key = JSON.stringify([artifactLocation.uri, region?.startLine]);
    if (!locations.has(key)) locations.set(key, position);
  }
  return [...locations.values()];
}
