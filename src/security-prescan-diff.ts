import type { PrescanCoverageWitness } from "./security-prescan-coverage-io.js";
import { splitGitleaksOccurrences } from "./security-prescan-source-diff.js";
import type { PrescanFinding, PrescanReport } from "./security-prescan.js";

export interface PrescanDiff {
  added: PrescanFinding[];
  removed: PrescanFinding[];
  unchanged: PrescanFinding[];
  unverified?: PrescanFinding[];
  coverageGaps?: PrescanFinding[];
  reportGaps?: { report: "baseline" | "latest"; status: "partial" | "malformed" }[];
}

function coverageGap(finding: PrescanFinding): boolean {
  return (
    finding.category === "secret-leak-skipped" || finding.category === "secret-leak-incomplete"
  );
}

function findingMap(report: PrescanReport): Map<string, PrescanFinding> {
  return new Map(
    report.findings
      .filter((finding) => !coverageGap(finding))
      .map((f) => [`${f.repo}\x00${f.category}\x00${f.detail}`, f]),
  );
}

function availableScopes(report: PrescanReport): Map<string, PrescanCoverageWitness | undefined> {
  const blocked = new Set(report.findings.filter(coverageGap).map(({ repo }) => repo));
  const scopes = new Map<string, PrescanCoverageWitness | undefined>();
  for (const witness of report.gitleaksCoverage ?? []) {
    const { repo } = witness;
    scopes.set(repo, scopes.has(repo) || blocked.has(repo) ? undefined : witness);
  }
  return scopes;
}

function matchingScope(
  before: PrescanCoverageWitness | undefined,
  after: PrescanCoverageWitness | undefined,
): boolean {
  return !!before && !!after && before.scope === after.scope && before.history === after.history;
}

function compareScopes(a: PrescanReport, b: PrescanReport) {
  const baseline = availableScopes(a);
  const latest = availableScopes(b);
  const gaps = new Map(b.findings.filter(coverageGap).map((f) => [f.repo, f]));
  const reportGaps: NonNullable<PrescanDiff["reportGaps"]> = [];
  if (a.readGap) reportGaps.push({ report: "baseline", status: a.readGap });
  if (b.readGap) reportGaps.push({ report: "latest", status: b.readGap });
  const unverified: PrescanFinding[] = [];
  const removed: PrescanFinding[] = [];
  const chronological = Date.parse(b.startedAt) > Date.parse(a.finishedAt);

  function recordAbsence(f: PrescanFinding): void {
    const isGitleaks = f.category === "secret-leak";
    const comparable =
      !isGitleaks || (chronological && matchingScope(baseline.get(f.repo), latest.get(f.repo)));
    if (comparable && reportGaps.length === 0) {
      removed.push(f);
      return;
    }
    unverified.push(f);
    if (isGitleaks && !gaps.has(f.repo)) {
      gaps.set(f.repo, unverifiedGitleaks(f.repo, b.finishedAt, chronological));
    }
  }

  return { removed, unverified, gaps, reportGaps, recordAbsence };
}

function unverifiedGitleaks(
  repo: string,
  timestamp: string,
  chronological: boolean,
): PrescanFinding {
  const detail = chronological
    ? "both reports must cover the same Git history and policy"
    : "the latest scan could not be verified as starting after the baseline";
  return {
    repo,
    timestamp,
    category: "secret-leak-incomplete",
    severity: "high",
    detail: `Gitleaks comparison unverified: ${detail}`,
    evidenceStatus: "unavailable",
    didNotRun: true,
  };
}

export function diffReports(a: PrescanReport, b: PrescanReport): PrescanDiff {
  const aKeys = findingMap(a);
  const bKeys = findingMap(b);
  const scope = compareScopes(a, b);
  const added: PrescanFinding[] = [];
  const unchanged: PrescanFinding[] = [];
  for (const [key, latest] of bKeys) {
    const baseline = aKeys.get(key);
    if (!baseline) {
      added.push(latest);
      continue;
    }
    const split = splitGitleaksOccurrences(baseline, latest);
    if (!split) {
      unchanged.push(latest);
      continue;
    }
    if (split.added) added.push(split.added);
    if (split.unchanged) unchanged.push(split.unchanged);
    if (split.absent) scope.recordAbsence(split.absent);
  }
  for (const [key, f] of aKeys) {
    if (!bKeys.has(key)) scope.recordAbsence(f);
  }
  return {
    added,
    unchanged,
    removed: scope.removed,
    ...(scope.unverified.length && { unverified: scope.unverified }),
    ...(scope.gaps.size && { coverageGaps: [...scope.gaps.values()] }),
    ...(scope.reportGaps.length && { reportGaps: scope.reportGaps }),
  };
}

function renderGaps(diff: PrescanDiff): string[] {
  const lines: string[] = [];
  if (diff.coverageGaps?.length) {
    lines.push("## Unverified Gitleaks coverage", "");
    for (const f of diff.coverageGaps) lines.push(`- ${f.repo}: ${f.detail}`);
    lines.push("");
  }
  for (const gap of diff.reportGaps ?? []) {
    lines.push(`- Saved ${gap.report} report: ${gap.status}`, "");
  }
  if (diff.unverified?.length)
    lines.push(`- Prior findings unresolved: ${diff.unverified.length}`, "");
  return lines;
}

export function renderDiff(diff: PrescanDiff): string {
  const historyAbsence = diff.removed.some(({ category }) => category === "secret-leak");
  const removalLabel = historyAbsence ? "Removed (absent from scan)" : "Removed (fixed)";
  const lines = [
    "# kit prescan diff",
    "",
    `- **Added (regressions)**: ${diff.added.length}`,
    `- **${removalLabel}**: ${diff.removed.length}`,
    `- **Unchanged (persistent)**: ${diff.unchanged.length}`,
    "",
    ...renderGaps(diff),
  ];
  if (diff.added.length) {
    lines.push(`## REGRESSIONS — new findings since baseline (${diff.added.length})`, "");
    for (const f of diff.added) {
      lines.push(`### ${f.repo} — ${f.category} (${f.severity})`, f.detail);
      if (f.remediation) lines.push(`> **Fix**: ${f.remediation}`);
      lines.push("");
    }
  }
  if (diff.removed.length) {
    const heading = historyAbsence ? "ABSENT IN COMPARABLE SCAN" : "FIXED — gone since baseline";
    lines.push(`## ${heading} (${diff.removed.length})`, "");
    for (const f of diff.removed)
      lines.push(`### ${f.repo} — ${f.category} (was ${f.severity})`, f.detail, "");
  }
  const changes = diff.added.length + diff.removed.length;
  if (changes === 0 && !diff.coverageGaps?.length && !diff.reportGaps?.length) {
    lines.push(
      "## No drift",
      "",
      `${diff.unchanged.length} finding(s) carried over unchanged. No regressions, no fixes.`,
    );
  }
  return lines.join("\n");
}
