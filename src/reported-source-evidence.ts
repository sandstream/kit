import { z } from "zod";
import { sanitizeDisplayText } from "./display-text.js";
import {
  archiveEvidenceSchema,
  findingEvidenceSchema,
  type ArchiveEvidence,
  type FindingEvidence,
} from "./finding-evidence.js";

/** A reported source position. A report may name no rule, so `pattern` is optional here. */
export type ReportedLocation = Omit<FindingEvidence, "pattern"> & { pattern?: string };

export type SourceEvidence = (
  | { status: "located"; locations: [ReportedLocation, ...ReportedLocation[]] }
  | { status: "missing" | "invalid" }
) & { reported?: ReportedLabels[] };

type ReportedLabels = { file?: string; pattern?: string };

export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingSource = {
  severity?: FindingSeverity;
  evidence: SourceEvidence;
  archiveEvidence?: ArchiveEvidence;
  revision?: string;
  package?: { ecosystem: string; name: string; version?: string };
  via?: string[];
};

const safeText = z.string().refine((text) => text.length > 0 && sanitizeDisplayText(text) === text);
const safeFile = z.string().refine((file) => {
  // Preserve literal spaces in file identities while rejecting unsafe display content.
  const spaced = file.replace(/ +/g, " ").replace(/^ | $/g, "");
  return spaced.length > 0 && sanitizeDisplayText(file) === spaced;
});
const reportedLocationSchema = findingEvidenceSchema.extend({
  file: safeFile,
  pattern: safeText,
});

/** A SARIF result may omit its rule. Its file and line still locate it. */
export const reportedPositionSchema = reportedLocationSchema.partial({ pattern: true });
export const reportedArchiveEvidenceSchema = archiveEvidenceSchema.extend({ file: safeFile });

export function reportedSourceEvidence(value: unknown): SourceEvidence {
  if (value === undefined) return { status: "missing" };
  const parsed = reportedLocationSchema.safeParse(value);
  return parsed.success ? { status: "located", locations: [parsed.data] } : { status: "invalid" };
}

export function reportedSourcePosition(
  file: unknown,
  line: unknown,
  pattern: unknown,
): SourceEvidence {
  return line === undefined
    ? { status: "missing" }
    : reportedSourceEvidence({ file, line, pattern });
}

export function validatedFindingLabel(value: unknown): string | undefined {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= 1024 &&
    sanitizeDisplayText(value) === value
    ? value
    : undefined;
}

export function validatedFindingFile(value: unknown): string | undefined {
  return typeof value === "string" && value.length <= 1024 && safeFile.safeParse(value).success
    ? value
    : undefined;
}

/** Preserve the labels a report supplies when it cannot identify a physical line. */
export function reportedFindingLabels(rawFile: unknown, rawPattern: unknown): SourceEvidence {
  const file = validatedFindingFile(rawFile);
  const pattern = validatedFindingLabel(rawPattern);
  const invalid = (rawFile !== undefined && !file) || (rawPattern !== undefined && !pattern);
  return {
    status: invalid ? "invalid" : "missing",
    ...(file || pattern
      ? { reported: [{ ...(file && { file }), ...(pattern && { pattern }) }] }
      : {}),
  };
}

/** Keep validated labels when an optional line is missing or its position is unusable. */
export function reportedPositionOrLabels(
  file: unknown,
  line: unknown,
  pattern: unknown,
): SourceEvidence {
  if (line === undefined) return reportedFindingLabels(file, pattern);
  const position = reportedSourcePosition(file, line, pattern);
  return position.status === "located"
    ? position
    : { ...reportedFindingLabels(file, pattern), status: "invalid" };
}

type LocationKey = (location: ReportedLocation) => unknown[];
const byRuleAndLine: LocationKey = ({ file, line, pattern }) => [file, line, pattern];

export function collectSourceEvidence(
  reports: Iterable<SourceEvidence>,
  key: LocationKey = byRuleAndLine,
): SourceEvidence {
  let fallback: "missing" | "invalid" = "missing";
  const unique = new Map<string, ReportedLocation>();
  const labels = new Map<string, ReportedLabels>();
  for (const report of reports) {
    if (report.status === "invalid") fallback = "invalid";
    for (const label of report.reported ?? []) {
      labels.set(JSON.stringify([label.file, label.pattern]), label);
    }
    if (report.status !== "located") continue;
    for (const location of report.locations) {
      const id = JSON.stringify(key(location));
      if (!unique.has(id)) unique.set(id, location);
    }
  }
  const [first, ...rest] = unique.values();
  const reported = labels.size > 0 ? { reported: [...labels.values()] } : {};
  return first
    ? { status: "located", locations: [first, ...rest], ...reported }
    : { status: fallback, ...reported };
}

export function mergeSourceEvidence(
  before: SourceEvidence | undefined,
  after: SourceEvidence,
): SourceEvidence {
  if (!before) return after;
  if (before.status !== "located" || after.status !== "located") {
    return collectSourceEvidence([before, after]);
  }
  // One finding merged from several reports keeps one position per file and line. Each scanner can
  // name the line by its own rule or advisory id, and the SARIF export has no field for that id.
  return collectSourceEvidence([before, after], ({ file, line }) => [file, line]);
}

export function mergeFindingSources(
  before: FindingSource[] | undefined,
  after: FindingSource[],
): FindingSource[] {
  if (!before) return after;
  const unique = new Map(before.concat(after).map((source) => [JSON.stringify(source), source]));
  return [...unique.values()];
}
