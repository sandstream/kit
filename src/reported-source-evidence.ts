import { z } from "zod";
import { sanitizeDisplayText } from "./display-text.js";
import { findingEvidenceSchema, type FindingEvidence } from "./finding-evidence.js";

export type SourceEvidence =
  | { status: "located"; locations: [FindingEvidence, ...FindingEvidence[]] }
  | { status: "missing" | "invalid"; reported?: { file?: string; pattern?: string } };

export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingSource = {
  severity: FindingSeverity;
  evidence: SourceEvidence;
  revision?: string;
  package?: { ecosystem: string; name: string; version?: string };
};

const safeText = z.string().refine((text) => text.length > 0 && sanitizeDisplayText(text) === text);
export const reportedLocationSchema = findingEvidenceSchema.extend({
  file: safeText,
  pattern: safeText,
});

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

export function collectSourceEvidence(reports: Iterable<SourceEvidence>): SourceEvidence {
  let fallback: "missing" | "invalid" = "missing";
  const unique = new Map<string, FindingEvidence>();
  for (const report of reports) {
    if (report.status === "invalid") fallback = "invalid";
    if (report.status !== "located") continue;
    for (const location of report.locations) {
      const { file, line, pattern } = location;
      unique.set(JSON.stringify([file, line, pattern]), location);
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
  return collectSourceEvidence([before, after]);
}
