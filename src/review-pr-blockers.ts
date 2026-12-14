/**
 * Deterministic PR-blocker projection for `kit review --pr-blockers`.
 *
 * Projects a full `ReviewReport` down to only the blocking items (failed findings, plus warn
 * findings in stages that did not pass, plus a fallback stage entry when a stage failed without
 * an explicit fail/warn row) so PR authors and CI logs see an actionable merge-blocker list
 * instead of every passing check. Zero LLM.
 */
import { c } from "./utils/colors.js";
import type { ReviewReport, ReviewStageName } from "./commands/review.js";

interface PrBlocker {
  stage: ReviewStageName;
  name: string;
  status: "fail" | "warn";
  detail: string;
  files?: string[];
}

interface PrBlockersSummary {
  ok: boolean;
  blocker_count: number;
  failed_stages: ReviewStageName[];
  blockers: PrBlocker[];
}

function stageBlockersOf(stage: ReviewReport["stages"][number]): PrBlocker[] {
  const hits = stage.findings.filter(
    (f) => f.status === "fail" || (!stage.ok && f.status === "warn"),
  );
  if (hits.length > 0) {
    return hits.map((f) => ({
      stage: stage.stage,
      name: f.name,
      status: f.status === "fail" ? "fail" : "warn",
      detail: f.detail,
      ...(f.files && f.files.length > 0 ? { files: [...f.files] } : {}),
    }));
  }
  return stage.ok
    ? []
    : [{ stage: stage.stage, name: stage.stage, status: "fail", detail: "stage gate failed" }];
}

/** Extract deterministic PR blockers from a collected `ReviewReport`. Pure. */
export function extractPrBlockers(report: ReviewReport): PrBlockersSummary {
  const blockers = report.stages.flatMap(stageBlockersOf);
  return {
    ok: report.ok && blockers.length === 0,
    blocker_count: blockers.length,
    failed_stages: [...report.failed],
    blockers,
  };
}

/** Render `kit review --pr-blockers` in compact human-readable form. */
export function renderPrBlockersText(summary: PrBlockersSummary): boolean {
  if (summary.ok) {
    console.log(`${c.green}✓ 0 PR blockers${c.reset}`);
    return true;
  }
  console.log(
    `${c.bold}${c.red}✗ ${summary.blocker_count} PR blocker(s)${c.reset} ${c.dim}(${summary.failed_stages.join(", ")})${c.reset}`,
  );
  for (const b of summary.blockers) {
    const badge = b.status === "fail" ? `${c.red}✗${c.reset}` : `${c.yellow}!${c.reset}`;
    console.log(`  ${badge} [${b.stage}] ${b.name}  ${c.dim}${b.detail}${c.reset}`);
    if (b.files) {
      for (const file of b.files) console.log(`      ${c.dim}- ${file}${c.reset}`);
    }
  }
  return false;
}

/** Render `kit review --pr-blockers` as JSON or compact text and return pass/fail. */
export function renderPrBlockers(report: ReviewReport, jsonMode: boolean): boolean {
  const summary = extractPrBlockers(report);
  if (jsonMode) {
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
    return summary.ok;
  }
  return renderPrBlockersText(summary);
}
