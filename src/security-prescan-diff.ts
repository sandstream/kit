import type {
  NpmPrescanCoverageWitness,
  PrescanCoverageWitness,
} from "./security-prescan-coverage-io.js";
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

function gitleaksCoverageGap(finding: PrescanFinding): boolean {
  return (
    finding.category === "secret-leak-skipped" || finding.category === "secret-leak-incomplete"
  );
}

export function npmAuditCoverageGap(finding: PrescanFinding): boolean {
  return (
    finding.category === "npm-audit-error" ||
    (finding.category === "npm-audit-skipped" &&
      finding.evidenceStatus === "unavailable" &&
      finding.didNotRun === true)
  );
}

export function bumblebeeCoverageGap({ category, detail }: PrescanFinding): boolean {
  return (
    category === "bumblebee-coverage" ||
    category === "bumblebee-catalog-stale" ||
    category === "bumblebee-catalog-missing" ||
    (category === "supply-chain" &&
      /^bumblebee (?:scan unavailable:|scan incomplete:|known-compromise scan errored)/i.test(
        detail,
      ))
  );
}

function scannerCategory({ category, detail }: PrescanFinding): string {
  // Historical Bumblebee findings used the generic supply-chain category.
  return category === "supply-chain" && detail.includes(" matches catalog ")
    ? "bumblebee"
    : category;
}

export function prescanScannerFinding(finding: PrescanFinding): boolean {
  return ["secret-leak", "npm-audit", "bumblebee"].includes(scannerCategory(finding));
}

function findingMap(report: PrescanReport): Map<string, PrescanFinding> {
  return new Map(
    report.findings
      .filter(
        (finding) =>
          !gitleaksCoverageGap(finding) &&
          !npmAuditCoverageGap(finding) &&
          !bumblebeeCoverageGap(finding),
      )
      .map((f) => [`${f.repo}\x00${f.category}\x00${f.detail}`, f]),
  );
}

function gitleaksScopes(report: PrescanReport): Map<string, PrescanCoverageWitness | undefined> {
  const blocked = new Set(report.findings.filter(gitleaksCoverageGap).map(({ repo }) => repo));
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

function npmAuditScopes(report: PrescanReport) {
  const blocked = new Set(report.findings.filter(npmAuditCoverageGap).map(({ repo }) => repo));
  const scopes = new Map<string, NpmPrescanCoverageWitness["lockfile"] | undefined>();
  for (const { repo, lockfile } of report.npmAuditCoverage ?? []) {
    scopes.set(repo, scopes.has(repo) || blocked.has(repo) ? undefined : lockfile);
  }
  return scopes;
}

function bumblebeeScopes(report: PrescanReport): Map<string, string | undefined> {
  const blocked = new Set(report.findings.filter(bumblebeeCoverageGap).map(({ repo }) => repo));
  const scopes = new Map<string, string | undefined>();
  for (const { repo, catalog } of report.bumblebeeCoverage ?? []) {
    scopes.set(repo, scopes.has(repo) || blocked.has(repo) ? undefined : catalog);
  }
  return scopes;
}

function compareBumblebee(a: PrescanReport, b: PrescanReport) {
  const baseline = bumblebeeScopes(a);
  const latest = bumblebeeScopes(b);
  return {
    gaps: new Map(
      b.findings.filter(bumblebeeCoverageGap).map((finding) => [finding.repo, finding]),
    ),
    sameScope: (repo: string) => {
      const before = baseline.get(repo);
      return before !== undefined && before === latest.get(repo);
    },
    unverified: unverifiedBumblebee,
  };
}

function compareScopes(a: PrescanReport, b: PrescanReport) {
  const baseline = gitleaksScopes(a);
  const latest = gitleaksScopes(b);
  const baselineNpm = npmAuditScopes(a);
  const latestNpm = npmAuditScopes(b);
  const gitleaksGaps = new Map(b.findings.filter(gitleaksCoverageGap).map((f) => [f.repo, f]));
  const npmAuditGaps = new Map(b.findings.filter(npmAuditCoverageGap).map((f) => [f.repo, f]));
  const scanners = new Map([
    [
      "secret-leak",
      {
        gaps: gitleaksGaps,
        sameScope: (repo: string) => matchingScope(baseline.get(repo), latest.get(repo)),
        unverified: unverifiedGitleaks,
      },
    ],
    [
      "npm-audit",
      {
        gaps: npmAuditGaps,
        sameScope: (repo: string) => {
          // A dependency fix can change the contents of the same lockfile.
          const before = baselineNpm.get(repo);
          return before !== undefined && before === latestNpm.get(repo);
        },
        unverified: unverifiedNpmAudit,
      },
    ],
    ["bumblebee", compareBumblebee(a, b)],
  ]);
  const reportGaps: NonNullable<PrescanDiff["reportGaps"]> = [];
  if (a.readGap) reportGaps.push({ report: "baseline", status: a.readGap });
  if (b.readGap) reportGaps.push({ report: "latest", status: b.readGap });
  const unverified: PrescanFinding[] = [];
  const removed: PrescanFinding[] = [];
  const chronological = Date.parse(b.startedAt) > Date.parse(a.finishedAt);

  function recordAbsence(f: PrescanFinding): void {
    const scanner = scanners.get(scannerCategory(f));
    const comparable = !scanner || (chronological && scanner.sameScope(f.repo));
    if (comparable && reportGaps.length === 0) {
      removed.push(f);
      return;
    }
    unverified.push(f);
    if (scanner && !scanner.gaps.has(f.repo)) {
      scanner.gaps.set(f.repo, scanner.unverified(f.repo, b.finishedAt, chronological));
    }
  }

  const coverageGaps = () => [...scanners.values()].flatMap(({ gaps }) => [...gaps.values()]);
  return { removed, unverified, coverageGaps, reportGaps, recordAbsence };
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

function unverifiedNpmAudit(
  repo: string,
  timestamp: string,
  chronological: boolean,
): PrescanFinding {
  const detail = chronological
    ? "both reports must prove complete audits of the same npm lockfile source"
    : "the latest scan could not be verified as starting after the baseline";
  return {
    repo,
    timestamp,
    category: "npm-audit-error",
    severity: "medium",
    detail: `npm audit comparison unverified: ${detail}`,
    evidenceStatus: "unavailable",
  };
}

function unverifiedBumblebee(
  repo: string,
  timestamp: string,
  chronological: boolean,
): PrescanFinding {
  const detail = chronological
    ? "both reports must prove complete Bumblebee scans using the same catalog and scanner"
    : "the latest scan could not be verified as starting after the baseline";
  return {
    repo,
    timestamp,
    category: "bumblebee-coverage",
    severity: "info",
    detail: `Bumblebee comparison unverified: ${detail}`,
    evidenceStatus: "unavailable",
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
  const coverageGaps = scope.coverageGaps();
  return {
    added,
    unchanged,
    removed: scope.removed,
    ...(scope.unverified.length && { unverified: scope.unverified }),
    ...(coverageGaps.length && { coverageGaps }),
    ...(scope.reportGaps.length && { reportGaps: scope.reportGaps }),
  };
}

function appendCoverageGaps(lines: string[], scanner: string, gaps: PrescanFinding[]): void {
  if (!gaps.length) return;
  lines.push(`## Unverified ${scanner} coverage`, "");
  for (const f of gaps) lines.push(`- ${f.repo}: ${f.detail}`);
  lines.push("");
}

function renderGaps(diff: PrescanDiff): string[] {
  const lines: string[] = [];
  const gaps = diff.coverageGaps ?? [];
  appendCoverageGaps(lines, "Gitleaks", gaps.filter(gitleaksCoverageGap));
  appendCoverageGaps(lines, "npm audit", gaps.filter(npmAuditCoverageGap));
  appendCoverageGaps(lines, "Bumblebee", gaps.filter(bumblebeeCoverageGap));
  for (const gap of diff.reportGaps ?? []) {
    lines.push(`- Saved ${gap.report} report: ${gap.status}`, "");
  }
  if (diff.unverified?.length)
    lines.push(`- Prior findings unresolved: ${diff.unverified.length}`, "");
  return lines;
}

export function renderDiff(diff: PrescanDiff): string {
  const scannerAbsence = diff.removed.some(prescanScannerFinding);
  const removalLabel = scannerAbsence ? "Removed (absent from scan)" : "Removed (fixed)";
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
    const heading = scannerAbsence ? "ABSENT IN COMPARABLE SCAN" : "FIXED — gone since baseline";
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
