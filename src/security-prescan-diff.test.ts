import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { diffReports, renderDiff } from "./security-prescan-diff.js";
import {
  loadReport,
  runPrescan,
  type PrescanFinding,
  type PrescanReport,
} from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function mkReport(
  findings: Array<Partial<{ repo: string; category: string; severity: string; detail: string }>>,
): PrescanReport {
  return {
    startedAt: "2026-06-09T00:00:00Z",
    finishedAt: "2026-06-09T00:01:00Z",
    root: "/r",
    repoCount: 1,
    findings: findings.map((f, i) => ({
      timestamp: `2026-06-09T00:00:0${i}Z`,
      repo: f.repo ?? "/r/a",
      category: f.category ?? "test",
      severity: (f.severity ?? "medium") as never,
      detail: f.detail ?? `finding ${i}`,
    })),
  };
}

it("identifies added findings when latest has new findings", () => {
  const baseline = mkReport([{ category: "gitignore-holes", detail: "x" }]);
  const latest = mkReport([
    { category: "gitignore-holes", detail: "x" },
    { category: "secret-leak", detail: "y" },
  ]);
  const diff = diffReports(baseline, latest);
  assert.equal(diff.added.length, 1);
  assert.equal(diff.added[0].category, "secret-leak");
  assert.equal(diff.removed.length, 0);
  assert.equal(diff.unchanged.length, 1);
});

it("keeps historical findings unresolved while removing ordinary missing findings", () => {
  const baseline = mkReport([
    { category: "gitignore-holes", detail: "x" },
    { category: "secret-leak", detail: "y", severity: "critical" },
    { category: "workflow-drift", detail: "gone" },
  ]);
  const latest = mkReport([{ category: "gitignore-holes", detail: "x" }]);
  const diff = diffReports(baseline, latest);
  assert.equal(diff.added.length, 0);
  assert.deepEqual(diff.removed, [baseline.findings[2]]);
  assert.deepEqual(diff.unverified, [baseline.findings[1]]);
  assert.equal(diff.unchanged.length, 1);
  assert.equal(diff.coverageGaps?.[0]?.evidenceStatus, "unavailable");
  assert.match(renderDiff(diff), /Prior findings unresolved: 1/);
});

it("handles identical reports (no drift)", () => {
  const r = mkReport([{ category: "x", detail: "y" }]);
  const diff = diffReports(r, r);
  assert.equal(diff.added.length, 0);
  assert.equal(diff.removed.length, 0);
  assert.equal(diff.unchanged.length, 1);
});

it("retains a differently worded legacy finding without claiming the prior one was fixed", () => {
  const baseline = mkReport([{ category: "secret-leak", detail: "file-a leaked" }]);
  const latest = mkReport([{ category: "secret-leak", detail: "file-b leaked" }]);
  const diff = diffReports(baseline, latest);
  assert.equal(diff.added.length, 1);
  assert.equal(diff.removed.length, 0);
  assert.deepEqual(diff.unverified, baseline.findings);
  assert.equal(diff.unchanged.length, 0);
});

it("counts repeated historical locations without relying on the report wording", () => {
  const baseline = mkReport([{ category: "secret-leak", detail: "prior evidence" }]);
  const latest = mkReport([{ category: "secret-leak", detail: "current evidence" }]);
  const source = (pattern: string) => ({
    severity: "critical" as const,
    revision: "a".repeat(40),
    evidence: {
      status: "located" as const,
      locations: [{ file: "notes.txt", line: 2, pattern }] as [
        { file: string; line: number; pattern: string },
      ],
    },
  });
  const first = source("first");
  const newer = source("other");
  Object.assign(baseline.findings[0], {
    findingSources: [first, first],
    expectedReportedFindingCount: 2,
  });
  Object.assign(latest.findings[0], {
    findingSources: [first, newer],
    expectedReportedFindingCount: 2,
  });
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added[0]?.findingSources, [newer]);
  assert.deepEqual(diff.unchanged[0]?.findingSources, [first]);
  assert.deepEqual(diff.unverified?.[0]?.findingSources, [first]);
  assert.equal(diff.removed.length, 0);
});

it("does not use a legacy summary as proof of the same structured finding", () => {
  const baseline = mkReport([{ category: "secret-leak", detail: "same report wording" }]);
  const latest = mkReport([{ category: "secret-leak", detail: "same report wording" }]);
  const structured: PrescanFinding = {
    ...baseline.findings[0],
    hasFindings: true,
    findingSources: [{ evidence: { status: "missing", reported: [{ pattern: "sample" }] } }],
  };
  baseline.findings[0] = structured;
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.unverified, [structured]);
  assert.equal(diff.removed.length, 0);
  assert.equal(diff.unchanged.length, 0);
  assert.deepEqual(diff.added, latest.findings);
});

it("reports an incomplete saved report and retains prior observations", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-incomplete-diff-"));
  t.after(() => rmTemp(dir));
  const baseline = mkReport([{ category: "gitignore-missing", detail: "known gap" }]);
  const keep = mkReport([{ category: "audit-gap", detail: "also present" }]);
  const file = join(dir, "latest.jsonl");
  writeFileSync(file, JSON.stringify(keep.findings[0]) + "\n{broken");
  const diff = diffReports(baseline, await loadReport(file));
  assert.deepEqual(diff.added, keep.findings);
  assert.deepEqual(diff.reportGaps, [{ report: "latest", status: "partial" }]);
  assert.deepEqual(diff.unverified, baseline.findings);
  assert.equal(diff.removed.length, 0);
});

it("loadReport parses JSONL findings file", async () => {
  const path = mkdtempSync(join(tmpdir(), "prescan-load-"));
  const file = join(path, "report.jsonl");
  const findings = [
    { timestamp: "t1", repo: "/r/a", category: "x", severity: "high", detail: "d1" },
    { timestamp: "t2", repo: "/r/b", category: "y", severity: "low", detail: "d2" },
  ];
  writeFileSync(file, findings.map((f) => JSON.stringify(f)).join("\n") + "\n");
  try {
    const report = await loadReport(file);
    assert.equal(report.findings.length, 2);
    assert.equal(report.repoCount, 2);
  } finally {
    rmTemp(path);
  }
});

it("renderDiff outputs human-readable markdown", () => {
  const baseline = mkReport([{ category: "old", detail: "fixed" }]);
  const latest = mkReport([{ category: "new", detail: "regression" }]);
  const md = renderDiff(diffReports(baseline, latest));
  assert.match(md, /Added \(regressions\)\*\*: 1/);
  assert.match(md, /Removed \(fixed\)\*\*: 1/);
  assert.match(md, /REGRESSIONS/);
  assert.match(md, /FIXED/);
});

it("renderDiff handles no-drift case", () => {
  const r = mkReport([{ category: "x", detail: "y" }]);
  const md = renderDiff(diffReports(r, r));
  assert.match(md, /No drift/);
});

const matchingScope = { repo: "/r/a", scope: "a".repeat(64), history: "b".repeat(64) };

function comparableReports() {
  const prior = mkReport([{ category: "secret-leak", detail: "historical fixture finding" }]);
  Object.assign(prior.findings[0], {
    hasFindings: true,
    evidenceStatus: "complete",
    expectedReportedFindingCount: 1,
    findingSources: [
      {
        severity: "critical",
        revision: "a".repeat(40),
        evidence: {
          status: "located",
          locations: [{ file: "notes.txt", line: 2, pattern: "fixture-marker" }],
        },
      },
    ],
  });
  return {
    baseline: { ...prior, gitleaksCoverage: [matchingScope] },
    latest: {
      ...mkReport([]),
      startedAt: "2026-06-09T00:02:00.000Z",
      finishedAt: "2026-06-09T00:03:00.000Z",
      gitleaksCoverage: [matchingScope],
    },
  };
}

it("reports an absent historical location only after a comparable scan", () => {
  const { baseline, latest } = comparableReports();
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.removed, baseline.findings);
  assert.equal(diff.unverified, undefined);
  assert.match(renderDiff(diff), /ABSENT FROM COMPARABLE SCAN/);
  assert.doesNotMatch(renderDiff(diff), /FIXED/);
});

it("requires the same history and policy from both scans", () => {
  const { baseline, latest } = comparableReports();
  for (const candidate of [
    { ...latest, startedAt: baseline.finishedAt },
    { ...latest, gitleaksCoverage: undefined },
    { ...latest, gitleaksCoverage: [matchingScope, matchingScope] },
    { ...latest, gitleaksCoverage: [{ ...matchingScope, repo: "/r/other" }] },
    { ...latest, gitleaksCoverage: [{ ...matchingScope, history: "c".repeat(64) }] },
    { ...latest, gitleaksCoverage: [{ ...matchingScope, scope: "c".repeat(64) }] },
    { ...latest, readGap: "partial" as const },
  ]) {
    const diff = diffReports(baseline, candidate);
    assert.deepEqual(diff.unverified, baseline.findings);
    assert.deepEqual(diff.removed, []);
  }
});

it("does not resolve legacy or invalid locations even with matching coverage", () => {
  const { baseline, latest } = comparableReports();
  const prior = baseline.findings[0];
  const missingLocation: PrescanFinding["findingSources"] = [
    { evidence: { status: "missing", reported: [{ pattern: "fixture-marker" }] } },
  ];
  for (const candidate of [
    { ...prior, findingSources: undefined },
    { ...prior, findingSources: missingLocation },
    { ...prior, expectedReportedFindingCount: 2 },
    { ...prior, evidenceStatus: "partial" as const },
  ]) {
    const diff = diffReports({ ...baseline, findings: [candidate] }, latest);
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, [candidate]);
  }
});

it("leaves a prior location unresolved when a new result lacks usable source evidence", () => {
  const { baseline, latest } = comparableReports();
  const invalid: PrescanFinding = {
    ...baseline.findings[0],
    timestamp: latest.startedAt,
    findingSources: [
      { evidence: { status: "missing", reported: [{ pattern: "fixture-marker" }] } },
    ],
  };
  const diff = diffReports(baseline, { ...latest, findings: [invalid] });
  assert.deepEqual(diff.added, [invalid]);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, baseline.findings);
});

it("keeps both findings files when concurrent prescans begin on the same timestamp", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-same-time-"));
  t.after(() => rmTemp(dir));
  const now = "2026-06-09T00:00:00.000Z";
  t.mock.timers.enable({ apis: ["Date"], now: new Date(now) });
  const produce = (detail: string) =>
    runPrescan({
      root: dir,
      outDir: join(dir, "results"),
      onlyChecks: ["fixture"],
      extraChecks: [
        {
          name: "fixture",
          scope: "global",
          tier: "default",
          run: async () => [
            { repo: dir, category: "fixture", severity: "low", detail, timestamp: now },
          ],
        },
      ],
    });
  const [a, b] = await Promise.all([produce("first observation"), produce("second observation")]);
  assert.ok(a.reportPath && b.reportPath);
  assert.notEqual(a.reportPath, b.reportPath);
  assert.equal((await loadReport(a.reportPath)).findings[0]?.detail, "first observation");
  assert.equal((await loadReport(b.reportPath)).findings[0]?.detail, "second observation");
});
