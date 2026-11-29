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

function sourceRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function readReportedFindingLabels(value: unknown): SourceEvidence[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return [{ status: "invalid" }];
  return value.map((entry) =>
    sourceRecord(entry) && (entry.file !== undefined || entry.pattern !== undefined)
      ? reportedFindingLabels(entry.file, entry.pattern)
      : { status: "invalid" },
  );
}

const reportLabel = z.string().refine((label) => validatedFindingLabel(label) !== undefined);
const reportFile = z.string().refine((file) => validatedFindingFile(file) !== undefined);
const reportedLabels = z
  .array(
    z
      .strictObject({ file: reportFile.optional(), pattern: reportLabel.optional() })
      .refine(({ file, pattern }) => file !== undefined || pattern !== undefined),
  )
  .optional();

const sourceEvidenceSchema = z.union([
  z.strictObject({
    status: z.literal("located"),
    locations: z.tuple([reportedLocationSchema]).rest(reportedLocationSchema),
    reported: reportedLabels,
  }),
  z.strictObject({ status: z.enum(["missing", "invalid"]), reported: reportedLabels }),
]);

const findingSourceSchema = z.strictObject({
  severity: z.enum(["critical", "high", "medium", "low"]).optional(),
  evidence: sourceEvidenceSchema,
  archiveEvidence: reportedArchiveEvidenceSchema.optional(),
  package: z
    .strictObject({
      ecosystem: reportLabel,
      name: reportLabel,
      version: reportLabel.optional(),
    })
    .optional(),
  revision: reportLabel.optional(),
  via: z.array(reportLabel).optional(),
});

const findingSourceSchemaWithRawEvidence = findingSourceSchema.extend({
  evidence: z.unknown().optional(),
  archiveEvidence: z.unknown().optional(),
});

function recoverSourceLocation(value: unknown, hasLabels: boolean): SourceEvidence {
  const position = reportedSourceEvidence(value);
  if (hasLabels || position.status === "located" || !sourceRecord(value)) return position;
  return reportedPositionOrLabels(value.file, value.line, value.pattern);
}

function recoverFindingSource(value: unknown): FindingSource | undefined {
  const raw = findingSourceSchemaWithRawEvidence.safeParse(value);
  if (!raw.success) return undefined;
  const { evidence, archiveEvidence, ...metadata } = raw.data;
  const archive = reportedArchiveEvidenceSchema.safeParse(archiveEvidence);
  const parsed = sourceEvidenceSchema.safeParse(evidence);
  const source = { ...metadata, ...(archive.success ? { archiveEvidence: archive.data } : {}) };
  if (parsed.success) return { ...source, evidence: parsed.data };
  if (!sourceRecord(evidence)) {
    if (!archive.success) return undefined;
    const labels = reportedFindingLabels(archive.data.file, archive.data.pattern);
    return { ...source, evidence: { ...labels, status: "invalid" } };
  }
  const parts = readReportedFindingLabels(evidence.reported);
  const hasLabels = parts.some(({ reported }) => reported?.length);
  parts.push({ status: "invalid" });
  if (evidence.status === "located" && Array.isArray(evidence.locations)) {
    for (const location of evidence.locations) {
      parts.push(recoverSourceLocation(location, hasLabels));
    }
  }
  return { ...source, evidence: collectSourceEvidence(parts) };
}

export function readFindingSources(value: unknown): {
  sources: FindingSource[];
  malformed: boolean;
} {
  if (value === undefined) return { sources: [], malformed: false };
  if (!Array.isArray(value)) return { sources: [], malformed: true };
  const sources: FindingSource[] = [];
  let malformed = false;
  for (const entry of value) {
    const parsed = findingSourceSchema.safeParse(entry);
    if (parsed.success) {
      sources.push(parsed.data);
      continue;
    }
    malformed = true;
    const recovered = recoverFindingSource(entry);
    if (recovered) sources.push(recovered);
  }
  return { sources, malformed };
}
