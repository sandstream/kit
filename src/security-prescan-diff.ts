import { splitGitleaksOccurrences } from "./security-prescan-source-diff.js";
import type { PrescanFinding, PrescanReport } from "./security-prescan.js";

export interface PrescanDiff {
  /** Findings present in B but not A. */
  added: PrescanFinding[];
  /** Ordinary findings present in A but not B. */
  removed: PrescanFinding[];
  /** Findings present in both. */
  unchanged: PrescanFinding[];
  unverified?: PrescanFinding[];
  coverageGaps?: PrescanFinding[];
  reportGaps?: { report: "baseline" | "latest"; status: "partial" | "malformed" }[];
}

function gitleaksCoverageGap(finding: PrescanFinding): boolean {
  return (
    finding.category === "secret-leak-skipped" || finding.category === "secret-leak-incomplete"
  );
}

function structuredSecretFinding(finding: PrescanFinding): boolean {
  return finding.category === "secret-leak" && finding.findingSources !== undefined;
}

function findingMap(report: PrescanReport): Map<string, PrescanFinding> {
  const rows = new Map<string, PrescanFinding>();
  for (const f of report.findings) {
    if (gitleaksCoverageGap(f)) continue;
    const structured = structuredSecretFinding(f);
    const key = JSON.stringify([f.repo, f.category, structured ? null : f.detail]);
    const prior = rows.get(key);
    if (structured && Array.isArray(prior?.findingSources) && Array.isArray(f.findingSources)) {
      rows.set(key, {
        ...f,
        findingSources: [...prior.findingSources, ...f.findingSources],
        expectedReportedFindingCount:
          (prior.expectedReportedFindingCount ?? prior.findingSources.length) +
          (f.expectedReportedFindingCount ?? f.findingSources.length),
      });
    } else {
      rows.set(key, f);
    }
  }
  return rows;
}

function comparePrescanCoverage(a: PrescanReport, b: PrescanReport) {
  const gaps = new Map(b.findings.filter(gitleaksCoverageGap).map((f) => [f.repo, f]));
  const reportGaps: NonNullable<PrescanDiff["reportGaps"]> = [];
  if (a.readGap) reportGaps.push({ report: "baseline", status: a.readGap });
  if (b.readGap) reportGaps.push({ report: "latest", status: b.readGap });
  const unverified: PrescanFinding[] = [];
  const removed: PrescanFinding[] = [];

  function recordAbsence(f: PrescanFinding): void {
    const historical = f.category === "secret-leak";
    if (!historical && reportGaps.length === 0) {
      removed.push(f);
      return;
    }
    unverified.push(f);
    if (historical && !gaps.has(f.repo))
      gaps.set(f.repo, {
        timestamp: b.finishedAt,
        repo: f.repo,
        category: "secret-leak-incomplete",
        severity: "high",
        detail:
          "Gitleaks comparison unverified: both reports must cover the same Git history and policy",
        evidenceStatus: "unavailable",
        didNotRun: true,
        scanIncomplete: true,
      });
  }
  return { removed, unverified, gaps, reportGaps, recordAbsence };
}

function diffMatchedFinding(
  baseline: PrescanFinding,
  latest: PrescanFinding,
  added: PrescanFinding[],
  unchanged: PrescanFinding[],
  recordAbsence: (f: PrescanFinding) => void,
): void {
  const split = splitGitleaksOccurrences(baseline, latest);
  if (split) {
    if (split.added) added.push(split.added);
    if (split.unchanged) unchanged.push(split.unchanged);
    if (split.absent) recordAbsence(split.absent);
  } else if (structuredSecretFinding(baseline)) {
    added.push(latest);
    recordAbsence(baseline);
  } else {
    unchanged.push(latest);
  }
}

export function diffReports(a: PrescanReport, b: PrescanReport): PrescanDiff {
  const aKeys = findingMap(a);
  const bKeys = findingMap(b);
  const coverage = comparePrescanCoverage(a, b);
  const added: PrescanFinding[] = [];
  const unchanged: PrescanFinding[] = [];
  for (const [key, latest] of bKeys) {
    const baseline = aKeys.get(key);
    if (!baseline) added.push(latest);
    else diffMatchedFinding(baseline, latest, added, unchanged, coverage.recordAbsence);
  }
  for (const [key, f] of aKeys) {
    if (!bKeys.has(key)) coverage.recordAbsence(f);
  }
  return {
    added,
    unchanged,
    removed: coverage.removed,
    ...(coverage.unverified.length && { unverified: coverage.unverified }),
    ...(coverage.gaps.size && { coverageGaps: [...coverage.gaps.values()] }),
    ...(coverage.reportGaps.length && { reportGaps: coverage.reportGaps }),
  };
}

function renderCoverageNotes(diff: PrescanDiff): string[] {
  const lines: string[] = [];
  if (diff.coverageGaps?.length) {
    lines.push("## Unverified Gitleaks coverage", "");
    for (const gap of diff.coverageGaps) lines.push(`- ${gap.repo}: ${gap.detail}`);
    lines.push("");
  }
  for (const gap of diff.reportGaps ?? [])
    lines.push(`- Saved ${gap.report} report: ${gap.status}`, "");
  if (diff.unverified?.length)
    lines.push(`- Prior findings unresolved: ${diff.unverified.length}`, "");

  return lines;
}

export function renderDiff(diff: PrescanDiff): string {
  const lines: string[] = [];
  lines.push(`# kit prescan diff`);
  lines.push("");
  lines.push(`- **Added (regressions)**: ${diff.added.length}`);
  lines.push(`- **Removed (fixed)**: ${diff.removed.length}`);
  lines.push(`- **Unchanged (persistent)**: ${diff.unchanged.length}`);
  lines.push("");

  const gaps = renderCoverageNotes(diff);
  lines.push(...gaps);

  if (diff.added.length) {
    lines.push(`## REGRESSIONS — new findings since baseline (${diff.added.length})`);
    lines.push("");
    for (const f of diff.added) {
      lines.push(`### ${f.repo} — ${f.category} (${f.severity})`);
      lines.push(f.detail);
      if (f.remediation) lines.push(`> **Fix**: ${f.remediation}`);
      lines.push("");
    }
  }

  if (diff.removed.length) {
    lines.push(`## FIXED — gone since baseline (${diff.removed.length})`);
    lines.push("");
    for (const f of diff.removed) {
      lines.push(`### ${f.repo} — ${f.category} (was ${f.severity})`);
      lines.push(f.detail);
      lines.push("");
    }
  }

  if (!diff.added.length && !diff.removed.length && !gaps.length) {
    lines.push(`## No drift`);
    lines.push("");
    lines.push(
      `${diff.unchanged.length} finding(s) carried over unchanged. No regressions, no fixes.`,
    );
  }

  return lines.join("\n");
}
