import { z } from "zod";
import { sanitizeDisplayText } from "./display-text.js";
import {
  archiveEvidenceSchema,
  findingEvidenceSchema,
  type ArchiveEvidence,
  type FindingEvidence,
} from "./finding-evidence.js";

export type SourceEvidence = (
  | { status: "located"; locations: [FindingEvidence, ...FindingEvidence[]] }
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
export const reportedLocationSchema = findingEvidenceSchema.extend({
  file: safeFile,
  pattern: safeText,
});
export const reportedArchiveEvidenceSchema = archiveEvidenceSchema.extend({ file: safeFile });

export const reportedLocationsSchema = z.tuple([reportedLocationSchema], reportedLocationSchema);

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

/** Check a literal Git-relative path before publishing it as a finding file. */
export function validatedGitFindingFile(value: unknown): string | undefined {
  const file = validatedFindingFile(value);
  if (!file || /^(?:\/|[a-z]:)|\\/i.test(file)) return undefined;
  return file.split("/").some((part) => !part || part === "." || part === "..") ? undefined : file;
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

export function collectSourceEvidence(reports: Iterable<SourceEvidence>): SourceEvidence {
  let fallback: "missing" | "invalid" = "missing";
  const unique = new Map<string, FindingEvidence>();
  const labels = new Map<string, ReportedLabels>();
  for (const report of reports) {
    if (report.status === "invalid") fallback = "invalid";
    for (const label of report.reported ?? []) {
      labels.set(JSON.stringify([label.file, label.pattern]), label);
    }
    if (report.status !== "located") continue;
    for (const location of report.locations) {
      const { file, line, pattern } = location;
      unique.set(JSON.stringify([file, line, pattern]), location);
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
  return before ? collectSourceEvidence([before, after]) : after;
}

export function mergeFindingSources(
  before: FindingSource[] | undefined,
  after: FindingSource[],
): FindingSource[] {
  if (!before) return after;
  const unique = new Map(before.concat(after).map((source) => [JSON.stringify(source), source]));
  return [...unique.values()];
}
