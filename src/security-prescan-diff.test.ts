import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { writePrescanReportPair } from "./security-prescan-coverage-io.js";
import {
  diffReports,
  loadReport,
  renderDiff,
  runPrescan,
  type PrescanFinding,
  type PrescanReport,
} from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const root = "/r";
const first = "/r/a";
const second = "/r/b";
const now = "2026-06-09T00:00:00Z";
const later = "2026-06-09T00:01:00Z";
const scope = "a".repeat(64);
const history = "b".repeat(64);
const sameRepo = { repo: first, scope, history };
const otherRepo = { repo: second, scope, history };

function report(
  entries: Omit<PrescanFinding, "timestamp">[],
  gitleaksCoverage?: { repo: string; scope: string; history: string }[],
  observedAt = now,
): PrescanReport {
  return {
    startedAt: observedAt,
    finishedAt: observedAt,
    root,
    repoCount: new Set(entries.map(({ repo }) => repo)).size,
    findings: entries.map((entry) => ({ ...entry, timestamp: now })),
    ...(gitleaksCoverage && { gitleaksCoverage }),
  };
}

const leak = {
  repo: first,
  category: "secret-leak",
  detail: "gitleaks reported leaks (see report)",
  severity: "critical",
} as const;
const incomplete = {
  repo: first,
  category: "secret-leak-incomplete",
  detail: "scanner did not complete",
  severity: "high",
} as const;

it("keeps previous leaks unresolved only for repos with incomplete Gitleaks coverage", () => {
  const baseline = report(
    [
      leak,
      { ...leak, repo: second },
      { repo: first, category: "gitignore-holes", detail: "missing patterns", severity: "high" },
    ],
    [sameRepo, otherRepo],
  );
  const latest = report([incomplete], [otherRepo], later);
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(
    diff.removed.map(({ repo, category }) => [repo, category]),
    [
      [second, "secret-leak"],
      [first, "gitignore-holes"],
    ],
  );
  assert.deepEqual(diff.coverageGaps, latest.findings);
  assert.match(renderDiff(diff), /Unverified Gitleaks coverage/);
});

it("keeps repeated skips visible without counting them as findings or fixes", () => {
  const skipped = report([
    { repo: first, category: "secret-leak-skipped", severity: "info", detail: "tool unavailable" },
  ]);
  const diff = diffReports(skipped, skipped);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unchanged, []);
  assert.deepEqual(diff.coverageGaps, skipped.findings);
  assert.doesNotMatch(renderDiff(diff), /No drift/);
});

it("keeps a reported finding even when the same run has a coverage gap", () => {
  const latest = report([leak, incomplete]);
  const diff = diffReports(report([]), latest);
  assert.deepEqual(diff.added, latest.findings.slice(0, 1));
  assert.deepEqual(diff.coverageGaps, latest.findings.slice(1));
});

it("retains a prior finding when legacy or other-repo output cannot prove its scan scope", () => {
  const baseline = report([leak], [sameRepo]);
  for (const latest of [report([]), report([], [otherRepo])]) {
    const diff = diffReports(baseline, latest);
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, baseline.findings);
    assert.equal(diff.coverageGaps?.[0]?.repo, first);
    assert.doesNotMatch(renderDiff(diff), /(?:^## FIXED|^## No drift)/m);
  }
});

it("credits absence when both reports cover the same local Git history and policy", () => {
  const baseline = report([leak], [sameRepo]);
  const diff = diffReports(baseline, report([], [sameRepo], later));
  assert.deepEqual(diff.removed, baseline.findings);
  assert.equal(diff.unverified, undefined);
  assert.equal(diff.coverageGaps, undefined);
  assert.match(renderDiff(diff), /ABSENT IN COMPARABLE SCAN/);
});

it("leaves disappearance unverified when the policy or Git history changed", () => {
  const baseline = report([leak], [sameRepo]);
  const updated = [
    { ...sameRepo, scope: "c".repeat(64) },
    { ...sameRepo, history: "d".repeat(64) },
  ];
  for (const witness of updated) {
    const diff = diffReports(baseline, report([], [witness], later));
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, baseline.findings);
    assert.equal(diff.coverageGaps?.length, 1);
  }
});

it("does not resolve a finding using an older saved scan of the same scope", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-compare-clock-"));
  t.after(() => rmTemp(dir));
  const baseline = join(dir, "baseline.jsonl");
  const older = join(dir, "earlier.jsonl");
  const overlap = join(dir, "overlapping.jsonl");
  const examined = join(dir, "latest.jsonl");
  const paired = [sameRepo];
  await writePrescanReportPair(
    baseline,
    JSON.stringify({ ...leak, timestamp: now }) + "\n",
    paired,
    "2026-06-09T00:00:00.000Z",
  );
  await writePrescanReportPair(older, "\n", paired, "2026-06-08T00:00:00.000Z");
  await writePrescanReportPair(
    overlap,
    "\n",
    paired,
    "2026-06-10T00:00:00.000Z",
    "2026-06-08T00:00:00.000Z",
  );
  await writePrescanReportPair(examined, "\n", paired, "2026-06-10T00:00:00.000Z");
  const previous = await loadReport(baseline);
  for (const path of [older, overlap]) {
    const stale = diffReports(previous, await loadReport(path));
    assert.deepEqual(stale.removed, []);
    assert.deepEqual(stale.unverified, previous.findings);
    assert.match(stale.coverageGaps?.[0]?.detail ?? "", /starting after the baseline/);
  }
  const comparable = diffReports(previous, await loadReport(examined));
  assert.deepEqual(comparable.removed, previous.findings);
  assert.equal(comparable.unverified, undefined);
});

it("keeps valid rows from broken JSONL and refuses to use the gaps as evidence of removal", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-jsonl-partial-"));
  t.after(() => rmTemp(dir));
  const path = join(dir, "readable-and-invalid.jsonl");
  const readable = { ...leak, repo: second, timestamp: now };
  writeFileSync(path, `null\n${JSON.stringify(readable)}\n{\n`);
  const latest = await loadReport(path);
  assert.deepEqual(latest.findings, [readable]);
  const previous = report([leak], [sameRepo]);
  const diff = diffReports(previous, latest);
  assert.deepEqual(diff.added, [readable]);
  assert.deepEqual(diff.unverified, previous.findings);
  assert.deepEqual(diff.reportGaps, [{ report: "latest", status: "partial" }]);
  writeFileSync(path, "{\n");
  const malformed = await loadReport(path);
  assert.deepEqual(malformed.findings, []);
  assert.equal(malformed.readGap, "malformed");
});

it("keeps both findings files when concurrent prescans begin on the same timestamp", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-same-time-"));
  t.after(() => rmTemp(dir));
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
          run: async () => [{ ...leak, category: "fixture", detail, timestamp: now }],
        },
      ],
    });
  const [a, b] = await Promise.all([produce("first observation"), produce("second observation")]);
  assert.ok(a.reportPath && b.reportPath);
  assert.notEqual(a.reportPath, b.reportPath);
  assert.equal((await loadReport(a.reportPath)).findings[0]?.detail, "first observation");
  assert.equal((await loadReport(b.reportPath)).findings[0]?.detail, "second observation");
});
