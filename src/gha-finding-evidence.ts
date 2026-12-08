import { posix } from "node:path";
import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedSourcePosition,
  validatedFindingLabel,
  type FindingSeverity,
  type FindingSource,
} from "./reported-source-evidence.js";

const WORKFLOW_DIR = posix.join(".github", "workflows");

function workflowReportPath(file: string): string | undefined {
  const portable = file.replaceAll("\\", posix.sep);
  const parts = portable.split(posix.sep);
  // Reject ambiguous segments before joining. Windows can alias trailing spaces and dots.
  if (
    portable.includes(":") ||
    parts.some((part) => !part || part.trim() !== part || part.endsWith("."))
  )
    return undefined;
  const path = parts.length === 1 ? posix.join(WORKFLOW_DIR, portable) : portable;
  return path.startsWith(WORKFLOW_DIR + posix.sep) ? validatedFindingLabel(path) : undefined;
}

export function workflowFindingSource(
  file: string,
  pattern: string,
  severity: FindingSeverity,
  lines: readonly number[],
): FindingSource {
  const path = workflowReportPath(file);
  const reported = reportedFindingLabels(path, pattern);
  if (!path) return { severity, evidence: { ...reported, status: "invalid" } };
  if (!lines.length) return { severity, evidence: reported };

  const evidence = collectSourceEvidence(
    lines.map((line) => reportedSourcePosition(path, line, pattern)),
  );
  return {
    severity,
    evidence: evidence.status === "located" ? evidence : { ...reported, status: "invalid" },
  };
}
