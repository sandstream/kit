import { z } from "zod";
import { sanitizeDisplayText } from "./display-text.js";
import { findingEvidenceSchema, type FindingEvidence } from "./finding-evidence.js";

/** A reported source position. A report may name no rule, so `pattern` is optional here. */
export type ReportedLocation = Omit<FindingEvidence, "pattern"> & { pattern?: string };

export type SourceEvidence =
  | { status: "located"; locations: [ReportedLocation, ...ReportedLocation[]] }
  | { status: "missing" | "invalid"; reported?: { file?: string; pattern?: string } };

export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingSource = {
  severity: FindingSeverity;
  evidence: SourceEvidence;
  revision?: string;
  package?: { ecosystem: string; name: string; version?: string };
};

const safeText = z.string().refine((text) => text.length > 0 && sanitizeDisplayText(text) === text);
const reportedLocationSchema = findingEvidenceSchema.extend({
  file: safeText,
  pattern: safeText,
});

/** A SARIF result may omit its rule. Its file and line still locate it. */
export const reportedPositionSchema = reportedLocationSchema.partial({ pattern: true });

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

type LocationKey = (location: ReportedLocation) => unknown[];
const byRuleAndLine: LocationKey = ({ file, line, pattern }) => [file, line, pattern];

export function collectSourceEvidence(
  reports: Iterable<SourceEvidence>,
  key: LocationKey = byRuleAndLine,
): SourceEvidence {
  let fallback: "missing" | "invalid" = "missing";
  const unique = new Map<string, ReportedLocation>();
  for (const report of reports) {
    if (report.status === "invalid") fallback = "invalid";
    if (report.status !== "located") continue;
    for (const location of report.locations) {
      const id = JSON.stringify(key(location));
      if (!unique.has(id)) unique.set(id, location);
    }
  }
  const [first, ...rest] = unique.values();
  return first ? { status: "located", locations: [first, ...rest] } : { status: fallback };
}

export function mergeSourceEvidence(
  before: SourceEvidence | undefined,
  after: SourceEvidence,
): SourceEvidence {
  if (before?.status !== "located") {
    return before?.status === "invalid" && after.status === "missing" ? before : after;
  }
  if (after.status !== "located") return before;
  // One finding merged from several reports keeps one position per file and line. Each scanner can
  // name the line by its own rule or advisory id, and the SARIF export has no field for that id.
  return collectSourceEvidence([before, after], ({ file, line }) => [file, line]);
}
