// `kit scope [--base <ref>] [--start <commit>] [--ai-share] [--json] [--budget]`: how far this branch has grown
// past its first commit (src/scope.ts), with the opt-in `[review]` thresholds (src/config-review.ts).
// `--budget` is the form the `scope-budget` pre-push hook and the CI templates run.
// A pure read of git; no model. Over a threshold, the run fails and asks for a person.
import { existsSync } from "node:fs";

import { resolveConfigPath } from "../cli-shared.js";
import { loadConfig } from "../config.js";
import {
  exceededThresholds,
  hasScopeThresholds,
  type ReviewConfig,
  type ScopeExceeded,
} from "../config-review.js";
import { measureScope, NoBranchCommitsError, type ScopeReport } from "../scope.js";
import { describeOracleChange } from "../scope-test-oracle.js";
import { measureAiShare, type AiShare } from "../scope-ai-share.js";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";

const n = (value: number) => value.toLocaleString("en-US");
const times = (value: number | null) => (value === null ? "n/a" : `${value.toFixed(1)}×`);
const share = (value: number | null) => (value === null ? "n/a" : `${Math.round(value * 100)}%`);

const LABELS: Record<ScopeExceeded["key"], string> = {
  max_growth: "growth",
  max_new_files: "files outside the start commit's set",
  max_test_share: "test share of lines added",
  flag_faked_calls: "network calls replaced by a random pick",
  flag_test_oracle: "test-oracle changes",
  flag_loosened: "check settings loosened",
};

function formatValue(item: ScopeExceeded): string {
  if (item.key === "max_growth") return `${times(item.value)} > ${item.max}`;
  if (item.key === "max_test_share") return `${share(item.value)} > ${share(item.max)}`;
  if (item.key === "flag_faked_calls") return `${item.value} file(s), flag_faked_calls = true`;
  if (item.key === "flag_test_oracle") return `${item.value} change(s), flag_test_oracle = true`;
  if (item.key === "flag_loosened") return `${item.value} setting(s), flag_loosened = true`;
  return `${item.value} > ${item.max}`;
}

function printList(label: string, paths: string[]): void {
  if (paths.length === 0) return;
  console.log(`    ${label} (${paths.length}):`);
  for (const path of paths) console.log(`      ${path}`);
}

function printReport(report: ScopeReport): void {
  const { outOfSet, added } = report;
  console.log(`${c.bold}Branch scope${c.reset}`);
  console.log(
    `  ${c.dim}base ${report.base.slice(0, 12)}, start ${report.start.slice(0, 12)}, head ${report.head.slice(0, 12)}${c.reset}\n`,
  );
  console.log(
    `  Growth:      ${times(report.growth)}  (${n(report.changedLines)} lines changed; ${n(report.startLines)} at the start commit)`,
  );
  console.log(
    `  Spread:      ${outOfSet.count} file(s) outside the start commit's ${report.startFiles} (${report.changedFiles} touched)`,
  );
  console.log(
    `  Test : prod: ${n(added.test)} : ${n(added.prod)} lines added (tests ${share(report.testShare)})`,
  );
  console.log(
    `  Behind main: ${plural(report.behind.commits, "commit")}  (on ${report.behind.ref}, not in this branch, so not tested with it; as of the last fetch)`,
  );
  printList("new production files", outOfSet.newProd);
  printList("existing production files", outOfSet.existingProd);
  printList("test files", outOfSet.tests);
  printSignals(report);
}

const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** The report-only signals: a faked call and a test-oracle change are a line each; round trips are only a count. */
function printSignals(report: ScopeReport): void {
  const { fakedCalls, roundTrips } = report;
  for (const call of fakedCalls) {
    const mark = call.returned
      ? ` (re-added after removal: ${plural(call.returned.blocks, "block")}, ${plural(call.returned.lines, "line")}, in ${call.returned.commits.join(", ")})`
      : "";
    console.log(
      `\n  ${c.yellow}Faked call?${c.reset}  network call replaced by a random pick in ${call.path} — a person should check this is not a stub${mark}`,
    );
  }
  printTestOracle(report);
  printLoosened(report);
  if (roundTrips.blocks > 0) {
    console.log(
      `${fakedCalls.length > 0 ? "" : "\n"}  ${c.dim}Round trips: ${plural(roundTrips.blocks, "block")} (${plural(roundTrips.lines, "line")}) in ${plural(roundTrips.files.length, "file")} removed and re-added later${c.reset}`,
    );
  }
}

/** One line per test-oracle change, with the first line that tripped it. */
function printTestOracle(report: ScopeReport): void {
  for (const change of report.testOracle) {
    console.log(
      `\n  ${c.yellow}Test oracle?${c.reset} ${describeOracleChange(change)}. A person should check that the test still tests the change.`,
    );
  }
}

/** One line per loosened check setting, with its file and both values. */
function printLoosened(report: ScopeReport): void {
  for (const l of report.loosened) {
    console.log(
      `\n  ${c.yellow}Loosened?${c.reset}   ${l.file}: ${l.setting} ${l.before} → ${l.after}. A check this branch made easier to pass; a person who means it should say so.`,
    );
  }
}

function printAiShare(ai: AiShare): void {
  const tools = Object.entries(ai.byTool)
    .sort(([, a], [, b]) => b - a)
    .map(([name, lines]) => `${name} ${n(lines)}`)
    .join(", ");
  console.log(
    `\n  AI share:    ${share(ai.share)} of ${n(ai.linesAdded)} lines added (${n(ai.aiLinesAdded)} in ${ai.aiCommits} of ${ai.commits} commit(s)${tools ? `: ${tools}` : ""})`,
  );
  console.log(`  ${c.dim}${ai.label}${c.reset}`);
}

function printVerdict(over: ScopeExceeded[], review: ReviewConfig | undefined): void {
  if (!review || Object.keys(review).length === 0) {
    console.log(
      `\n  ${c.dim}No [review] thresholds set in .kit.toml (max_growth, max_new_files, max_test_share, flag_faked_calls, flag_test_oracle, flag_loosened): report only.${c.reset}`,
    );
    return;
  }
  if (over.length === 0) {
    console.log(`\n  ${c.green}Within the [review] thresholds.${c.reset}`);
    return;
  }
  console.log(`\n  ${c.yellow}Over the [review] thresholds set in .kit.toml:${c.reset}`);
  for (const item of over) console.log(`    ${item.key}: ${LABELS[item.key]} ${formatValue(item)}`);
  console.log(
    `  A person should look at this branch before it grows further. kit measured the numbers; whether the change is wanted is for that person to judge.`,
  );
}

async function readReview(): Promise<ReviewConfig | undefined> {
  const path = resolveConfigPath();
  return existsSync(path) ? (await loadConfig(path)).review : undefined;
}

/** The AI share when `--ai-share` asks for it; null when it could not be measured (already printed). */
async function aiShareIfAsked(
  argv: string[],
  report: ScopeReport,
): Promise<AiShare | undefined | null> {
  if (!hasFlag(argv, "--ai-share")) return undefined;
  try {
    return await measureAiShare(process.cwd(), report.base, report.head);
  } catch (err) {
    console.error(
      `${c.red}kit scope: ${err instanceof Error ? err.message : String(err)}${c.reset}`,
    );
    return null;
  }
}

/**
 * `--budget`: one line and a pass when there is nothing to hold the branch to: no `[review]`
 * threshold is set (a hook installed before a person chose a number must not block), or the head
 * has no commit after the base (a push of the default branch itself). Null: measure as usual.
 */
function budgetPass(review: ReviewConfig | undefined, err?: unknown): string | null {
  if (err instanceof NoBranchCommitsError) return `${err.message}: nothing to measure`;
  if (err === undefined && !hasScopeThresholds(review)) {
    return "no [review] threshold set in .kit.toml (max_growth, max_new_files, max_test_share, flag_faked_calls, flag_test_oracle): nothing to hold the branch to";
  }
  return null;
}

function printBudgetPass(line: string): true {
  console.log(`${c.dim}kit scope --budget: ${line}, passing.${c.reset}`);
  return true;
}

/**
 * The `[review]` config and the measured report, or the run's result when it ends here: a
 * `--budget` pass (one line) or an error (printed).
 */
async function readAndMeasure(
  argv: string[],
  budget: boolean,
): Promise<{ report: ScopeReport; review: ReviewConfig | undefined } | boolean> {
  let review: ReviewConfig | undefined;
  try {
    review = await readReview();
    const skip = budget ? budgetPass(review) : null;
    if (skip) return printBudgetPass(skip);
    const report = await measureScope({
      cwd: process.cwd(),
      base: flagValue(argv, "--base"),
      start: flagValue(argv, "--start"),
    });
    return { report, review };
  } catch (err) {
    const skip = budget ? budgetPass(review, err) : null;
    if (skip) return printBudgetPass(skip);
    const message = err instanceof Error ? err.message : String(err);
    console.error(`${c.red}kit scope: ${message}${c.reset}`);
    return false;
  }
}

export async function cmdScope(): Promise<boolean> {
  const argv = process.argv;
  const json = hasFlag(argv, "--json");
  const measured = await readAndMeasure(argv, hasFlag(argv, "--budget"));
  if (typeof measured === "boolean") return measured;
  const { report, review } = measured;
  const aiShare = await aiShareIfAsked(argv, report);
  if (aiShare === null) return false;
  const over = exceededThresholds(report, review);
  if (json) {
    const extra = aiShare ? { aiShare } : {};
    console.log(
      JSON.stringify({ ...report, ...extra, thresholds: review ?? null, exceeded: over }, null, 2),
    );
  } else {
    printReport(report);
    if (aiShare) printAiShare(aiShare);
    printVerdict(over, review);
  }
  return over.length === 0;
}
