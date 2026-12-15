import { resolve } from "node:path";
import type {
  PrescanDiff,
  PrescanFinding,
  PrescanOptions,
  PrescanReport,
} from "../security-prescan.js";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";

function prescanComparisonComplete(diff: PrescanDiff): boolean {
  return !diff.coverageGaps?.length && !diff.reportGaps?.length && !diff.unverified?.length;
}

function printPrescanCoverageGaps(diff: PrescanDiff): void {
  for (const gap of diff.coverageGaps ?? []) {
    console.log(`${c.yellow}Unverified coverage${c.reset} for ${gap.repo}: ${gap.detail}`);
  }
  for (const gap of diff.reportGaps ?? []) {
    console.log(`${c.yellow}Saved ${gap.report} report${c.reset}: ${gap.status}`);
  }
  if (diff.unverified?.length) {
    console.log(`${c.yellow}Prior findings unresolved${c.reset}: ${diff.unverified.length}`);
  }
}

function prescanComparisonDiagnostics(diff: PrescanDiff) {
  const { coverageGaps, reportGaps, unverified } = diff;
  return { coverageGaps, reportGaps, unverified };
}

function printPrescanRemovals(findings: PrescanFinding[], heading: string): void {
  if (!findings.length) return;
  console.log(`${c.green}${heading}:${c.reset}`);
  for (const f of findings.slice(0, 10)) {
    console.log(`  ${c.green}✓${c.reset} ${f.repo} — ${f.category}: ${f.detail.slice(0, 80)}`);
  }
  if (findings.length > 10) console.log(`  ${c.dim}…and ${findings.length - 10} more${c.reset}`);
  console.log();
}

async function compareCurrentPrescan(
  vsBaseline: string,
  report: PrescanReport,
  format: "text" | "json",
): Promise<boolean> {
  const { loadReport, diffReports } = await import("../security-prescan.js");
  const diff = diffReports(await loadReport(vsBaseline), report);
  const history = diff.removed.filter(({ category }) => category === "secret-leak");
  if (format === "json") {
    process.stdout.write(
      JSON.stringify(
        {
          baseline: vsBaseline,
          addedCount: diff.added.length,
          removedCount: diff.removed.length,
          unchangedCount: diff.unchanged.length,
          added: diff.added,
          ...(history.length && { absentFromComparableScan: history }),
          ...prescanComparisonDiagnostics(diff),
        },
        null,
        2,
      ) + "\n",
    );
  } else {
    console.log(
      `${c.bold}${c.cyan}drift report${c.reset}: ${diff.added.length} new finding(s) since baseline`,
    );
    if (diff.added.length === 0 && prescanComparisonComplete(diff)) {
      console.log(`${c.green}✓ no regressions${c.reset}`);
    }
    for (const f of diff.added.slice(0, 30)) {
      const sevColor = f.severity === "critical" || f.severity === "high" ? c.red : c.yellow;
      console.log(
        `  ${sevColor}•${c.reset} ${f.repo} — ${f.category} (${f.severity}): ${f.detail.slice(0, 80)}`,
      );
    }
    if (diff.added.length > 30) {
      console.log(`  ${c.dim}…and ${diff.added.length - 30} more${c.reset}`);
    }
    printPrescanRemovals(history, "Absent from comparable scan");
    printPrescanCoverageGaps(diff);
  }
  return diff.added.length === 0 && prescanComparisonComplete(diff);
}

export async function cmdSecurityPrescan(): Promise<boolean> {
  const root = process.argv[4];
  if (!root) {
    console.error(
      `${c.red}Usage: kit security prescan <path> [--deep] [--exclude=<substr>,<substr>] [--only=<check>,<check>] [--skip=<check>,<check>] [--vs-baseline=<path.jsonl>] [--format=text|json]${c.reset}`,
    );
    console.error(
      `${c.dim}Example: kit security prescan ~/projects --deep --exclude=convex-backend,sentry-self-hosted${c.reset}`,
    );
    return false;
  }
  const deep = hasFlag(process.argv, "--deep");
  // Comma lists via flagValue so `--only a,b` works as well as `--only=a,b`. These read only the
  // `=` spelling before, which made the conventional space form a silently ignored flag: the token
  // after it is not `--`-prefixed, so `unknownFlags` skips it too and nothing complains.
  const commaList = (name: string): string[] | undefined => {
    const raw = flagValue(process.argv, name);
    if (raw === undefined) return undefined;
    return raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  };
  const exclude = commaList("--exclude") ?? [];
  const onlyChecks = commaList("--only");
  const skipChecks = commaList("--skip");
  const formatArg = flagValue(process.argv, "--format");
  const format: "text" | "json" = formatArg === "json" ? "json" : "text";
  // --vs-baseline=<path> turns prescan into a drift-detector: run once,
  // diff against a baseline JSONL and report regressions or incomplete comparisons.
  // Designed for cron / systemd-timer / GitHub Actions schedule.
  const vsBaseline = flagValue(process.argv, "--vs-baseline");
  const { runPrescan } = await import("../security-prescan.js");

  if (format === "text") {
    console.log(`${c.bold}${c.cyan}kit security prescan${c.reset}`);
    console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);
    console.log(`  ${c.dim}root:${c.reset} ${root}`);
    console.log(
      `  ${c.dim}mode:${c.reset} ${deep ? "deep (default + CVE + workflow-drift + audit-gap + bumblebee)" : "default-bundle"}`,
    );
    if (exclude.length) console.log(`  ${c.dim}exclude:${c.reset} ${exclude.join(", ")}`);
    console.log();
  }

  const startMs = Date.now();
  const options = { root: resolve(root), deep, exclude, onlyChecks, skipChecks };
  const report = await runPrescan(options);
  const durSec = Math.round((Date.now() - startMs) / 1000);

  if (vsBaseline) return compareCurrentPrescan(vsBaseline, report, format);

  return printCurrentPrescan(report, format, options, durSec);
}

function printCurrentPrescan(
  report: PrescanReport,
  format: "text" | "json",
  { deep, exclude, onlyChecks, skipChecks }: PrescanOptions,
  durSec: number,
): boolean {
  const bySev: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of report.findings) bySev[f.severity] = (bySev[f.severity] ?? 0) + 1;
  const requiresHistory =
    onlyChecks?.includes("secret-leak") && !skipChecks?.includes("secret-leak");
  const historyUnavailable =
    requiresHistory && report.findings.some((f) => f.category === "secret-leak-skipped");
  const ok = bySev.critical === 0 && bySev.high === 0 && !historyUnavailable;

  if (format === "json") {
    // Emit machine-readable summary; raw findings live in report.reportPath.
    process.stdout.write(
      JSON.stringify(
        {
          startedAt: report.startedAt,
          finishedAt: report.finishedAt,
          durationSec: durSec,
          root: report.root,
          mode: deep ? "deep" : "default",
          exclude,
          repoCount: report.repoCount,
          findingCount: report.findings.length,
          bySeverity: bySev,
          reportPath: report.reportPath,
          summaryPath: report.summaryPath,
          coveragePath: report.coveragePath,
          findings: report.findings,
        },
        null,
        2,
      ) + "\n",
    );
    return ok;
  }

  printPrescanSummary(report, bySev, durSec);
  return ok;
}

function printPrescanSummary(
  report: PrescanReport,
  bySev: Record<string, number>,
  durSec: number,
): void {
  console.log(`${c.bold}Scanned${c.reset} ${report.repoCount} repo(s) in ${durSec}s`);
  console.log(`${c.bold}Findings${c.reset}: ${report.findings.length} total`);
  if (bySev.critical) console.log(`  ${c.red}critical${c.reset}: ${bySev.critical}`);
  if (bySev.high) console.log(`  ${c.red}high    ${c.reset}: ${bySev.high}`);
  if (bySev.medium) console.log(`  ${c.yellow}medium  ${c.reset}: ${bySev.medium}`);
  if (bySev.low) console.log(`  ${c.dim}low     ${c.reset}: ${bySev.low}`);
  if (bySev.info) console.log(`  ${c.dim}info    ${c.reset}: ${bySev.info}`);
  console.log();
  if (report.reportPath) console.log(`${c.dim}  raw:${c.reset}     ${report.reportPath}`);
  if (report.summaryPath) console.log(`${c.dim}  summary:${c.reset} ${report.summaryPath}`);
  if (report.coveragePath) console.log(`${c.dim}  coverage:${c.reset} ${report.coveragePath}`);
  console.log();
}

/**
 * `kit security prescan-diff <baseline.jsonl> <latest.jsonl>` — drift report.
 *
 * Reads two prescan-JSONL files (the raw report, NOT the summary.md), and
 * compares findings and reports the coverage needed to resolve prior findings.
 *
 * Use case: schedule a baseline prescan at first-install, then re-run
 * weekly and diff against the baseline to surface NEW security gaps
 * introduced since.
 */
export async function cmdSecurityPrescanDiff(): Promise<boolean> {
  const baseline = process.argv[4];
  const latest = process.argv[5];
  if (!baseline || !latest) {
    console.error(
      `${c.red}Usage: kit security prescan-diff <baseline.jsonl> <latest.jsonl> [--format=text|json]${c.reset}`,
    );
    console.error(
      `${c.dim}Example: kit security prescan-diff ~/.kit/prescans/baseline.jsonl ~/.kit/prescans/latest.jsonl${c.reset}`,
    );
    return false;
  }
  const formatArg = flagValue(process.argv, "--format");
  const format: "text" | "json" = formatArg === "json" ? "json" : "text";
  const { loadReport, diffReports } = await import("../security-prescan.js");

  const a = await loadReport(baseline);
  const b = await loadReport(latest);
  const diff = diffReports(a, b);

  if (format === "json") {
    process.stdout.write(
      JSON.stringify(
        {
          baseline,
          latest,
          addedCount: diff.added.length,
          removedCount: diff.removed.length,
          unchangedCount: diff.unchanged.length,
          added: diff.added,
          removed: diff.removed,
          ...prescanComparisonDiagnostics(diff),
        },
        null,
        2,
      ) + "\n",
    );
    return diff.added.length === 0 && prescanComparisonComplete(diff);
  }

  console.log(`${c.bold}${c.cyan}kit security prescan-diff${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);
  console.log(`  ${c.dim}baseline:${c.reset} ${baseline}`);
  console.log(`  ${c.dim}latest:  ${c.reset} ${latest}\n`);
  console.log(
    `${c.bold}Added (regressions)${c.reset}: ${diff.added.length > 0 ? c.red : c.green}${diff.added.length}${c.reset}`,
  );
  const history = diff.removed.filter(({ category }) => category === "secret-leak");
  const removalLabel = history.length ? "Removed" : "Removed (fixed)";
  console.log(`${c.bold}${removalLabel}${c.reset}: ${c.green}${diff.removed.length}${c.reset}`);
  console.log(
    `${c.bold}Unchanged${c.reset}:           ${c.dim}${diff.unchanged.length}${c.reset}\n`,
  );
  if (diff.added.length) {
    console.log(`${c.red}New findings since baseline:${c.reset}`);
    for (const f of diff.added.slice(0, 20)) {
      console.log(`  ${c.red}•${c.reset} ${f.repo} — ${f.category}: ${f.detail.slice(0, 80)}`);
    }
    if (diff.added.length > 20) {
      console.log(`  ${c.dim}…and ${diff.added.length - 20} more${c.reset}`);
    }
    console.log();
  }
  printPrescanRemovals(
    diff.removed.filter(({ category }) => category !== "secret-leak"),
    "Resolved since baseline",
  );
  printPrescanRemovals(history, "Absent from comparable scan");
  printPrescanCoverageGaps(diff);
  return diff.added.length === 0 && prescanComparisonComplete(diff);
}
