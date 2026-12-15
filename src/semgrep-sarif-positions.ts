import { sep } from "node:path";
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
  const coordinates = [startLine, startColumn, endLine, endColumn];
  const checked = coordinates.map(coordinate);
  const [line, column, lastLine, lastColumn] = checked;
  return {
    line,
    column,
    endLine: lastLine,
    endColumn: lastColumn,
    malformed:
      coordinates.some((value, index) => value !== undefined && checked[index] === undefined) ||
      reversedSpan(line, column, lastLine, lastColumn),
  };
}

function reversedSpan(
  line: number | undefined,
  column: number | undefined,
  endLine: number | undefined,
  endColumn: number | undefined,
): boolean {
  if (line === undefined || endLine === undefined) return false;
  return (
    endLine < line ||
    (endLine === line && column !== undefined && endColumn !== undefined && endColumn < column)
  );
}

export function semgrepOccurrencePath(path: string): string {
  return sep === "\\" ? semgrepPathKey(path) : path.replace(/^(?:\.\/)+/, "");
}

function localPath(uri: unknown): string | undefined {
  if (!reportText(uri)) return undefined;
  try {
    return decodeURI(uri);
  } catch {
    return undefined;
  }
}

function supportedBase(artifact: unknown): boolean {
  const base = field(artifact, "uriBaseId");
  return base === undefined || base === "%SRCROOT%";
}

function artifactUri(artifact: unknown): string | undefined {
  return supportedBase(artifact) ? localPath(field(artifact, "uri")) : undefined;
}

function artifactPath(artifact: unknown, artifacts: unknown) {
  const index = field(artifact, "index");
  const uri = field(artifact, "uri");
  const direct = artifactUri(artifact);
  const indexed = artifactUri(field(indexedSarifEntry(artifacts, index), "location"));
  return {
    path: direct ?? indexed ?? "",
    malformed:
      !supportedBase(artifact) ||
      (index !== undefined && index !== -1 && indexed === undefined) ||
      (uri !== undefined && direct === undefined) ||
      (direct !== undefined &&
        indexed !== undefined &&
        semgrepOccurrencePath(direct) !== semgrepOccurrencePath(indexed)),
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
    path: semgrepOccurrencePath(path),
    malformed: malformed || span.malformed || (region !== undefined && !scannerRecord(region)),
    source: semgrepPairedSource(read, path, { line: startLine }, rule),
    incomplete: incompleteLocation(value, physical),
  };
}

function incompleteLocation(value: unknown, physical: unknown): boolean {
  return [field(value, "properties"), field(physical, "properties")].some(
    (properties) => semgrepSarifProperties(properties).incomplete,
  );
}

function projectedPosition({
  source,
  column,
  endLine,
  endColumn,
  malformed,
}: SemgrepSourcePosition) {
  const position = source.status === "located" ? source.locations[0] : undefined;
  const file = position?.file ?? source.reported?.find((label) => label.file)?.file;
  if (!file) return undefined;
  return {
    physicalLocation: {
      artifactLocation: { uri: file },
      ...(position && {
        region: {
          startLine: position.line,
          ...(!malformed && { startColumn: column, endLine, endColumn }),
        },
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
