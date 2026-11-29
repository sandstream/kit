import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedSourcePosition,
  type FindingSeverity,
  type FindingSource,
} from "./reported-source-evidence.js";

export function workflowFindingSource(
  file: string,
  pattern: string,
  severity: FindingSeverity,
  lines: readonly number[],
): FindingSource {
  const path = file.startsWith(".github/workflows/") ? file : `.github/workflows/${file}`;
  return {
    severity,
    evidence: lines.length
      ? collectSourceEvidence(lines.map((line) => reportedSourcePosition(path, line, pattern)))
      : reportedFindingLabels(path, pattern),
  };
}
