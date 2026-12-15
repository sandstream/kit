import {
  reportedPositionOrLabels,
  validatedFindingFile,
  validatedFindingLabel,
  type SourceEvidence,
} from "./reported-source-evidence.js";
import type { SemgrepReasonEvidence } from "./semgrep-reason-evidence.js";

export const SARIF_REPORTED_SEMGREP_MARKS_PROPERTY = "sandstreamKit/reportedSemgrepMarks";

export type SemgrepReportedMark = {
  status: "unverified";
  sourceEvidence: SourceEvidence;
  reasonEvidence?: SemgrepReasonEvidence;
};

function localFile(value: string | undefined): string | undefined {
  const file = validatedFindingFile(value);
  if (!file || /^(?:\/|~(?:\/|$)|[a-z][a-z\d+.-]*:)|\\/i.test(file)) return undefined;
  return file.split("/").some((part) => part === "" || part === "." || part === "..")
    ? undefined
    : file;
}

function ruleId(value: string | undefined): string | undefined {
  const rule = validatedFindingLabel(value);
  return rule && /^[a-z\d][a-z\d._/-]{0,255}$/i.test(rule) ? rule : undefined;
}

/** The coordinates describe the finding. Semgrep does not locate or justify the mark itself. */
export function semgrepReportedMark(
  file: string | undefined,
  line: unknown,
  pattern: string | undefined,
): SemgrepReportedMark {
  const path = localFile(file);
  const rule = ruleId(pattern);
  const position =
    path && rule && typeof line === "number" && Number.isSafeInteger(line) && line > 0
      ? line
      : undefined;
  return { status: "unverified", sourceEvidence: reportedPositionOrLabels(path, position, rule) };
}
