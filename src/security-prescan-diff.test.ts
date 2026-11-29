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
const npmWitness = { repo: first, lockfile: "package-lock.json" } as const;
const otherNpmWitness = { ...npmWitness, repo: second };

function report(
  entries: Omit<PrescanFinding, "timestamp">[],
  gitleaksCoverage?: { repo: string; scope: string; history: string }[],
  observedAt = now,
  npmAuditCoverage?: PrescanReport["npmAuditCoverage"],
): PrescanReport {
  return {
    startedAt: observedAt,
    finishedAt: observedAt,
    root,
    repoCount: new Set(entries.map(({ repo }) => repo)).size,
    findings: entries.map((entry) => ({ ...entry, timestamp: now })),
    ...(gitleaksCoverage && { gitleaksCoverage }),
    ...(npmAuditCoverage && { npmAuditCoverage }),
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
const npmAuditFinding = {
  repo: first,
  category: "npm-audit",
  detail: "1 high vulnerability in the first project",
  severity: "high",
} as const;
const npmAuditUnavailable = {
  repo: first,
  category: "npm-audit-skipped",
  detail: "Package advisory checks are unavailable in air-gap mode.",
  severity: "info",
  evidenceStatus: "unavailable",
  didNotRun: true,
} as const;

const bumblebeeFinding = {
  repo: first,
  category: "supply-chain",
  detail: "npm/fixture@1.0.0 matches catalog Fixture (fixture) in package-lock.json",
  severity: "medium",
} as const;
const bumblebeeWitness = { repo: first, catalog: "c".repeat(64) };

it("keeps an earlier Bumblebee finding unresolved without comparable catalog evidence", () => {
  const baseline = { ...report([bumblebeeFinding]), bumblebeeCoverage: [bumblebeeWitness] };
  const stale = {
    repo: first,
    category: "bumblebee-coverage",
    severity: "info",
    evidenceStatus: "stale",
    detail: "catalog is stale",
  } as const;
  const latest = report([], [], later);
  const changed = { ...latest, bumblebeeCoverage: [{ repo: first, catalog: "d".repeat(64) }] };
  const partial = { ...report([stale], [], later), bumblebeeCoverage: [bumblebeeWitness] };
  for (const after of [latest, changed, partial]) {
    const diff = diffReports(baseline, after);
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, baseline.findings);
    assert.equal(diff.coverageGaps?.[0]?.category, "bumblebee-coverage");
    assert.match(renderDiff(diff), /Unverified Bumblebee coverage/);
  }
});

it("reports absent Bumblebee findings with comparable catalog evidence from a later scan", () => {
  const coverage = { bumblebeeCoverage: [bumblebeeWitness] };
  const baseline = { ...report([bumblebeeFinding]), ...coverage };
  const latest = { ...report([], [], later), ...coverage };
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.removed, baseline.findings);
  assert.equal(diff.unverified, undefined);
  assert.match(renderDiff(diff), /ABSENT IN COMPARABLE SCAN/);
});

it("keeps each prior finding unresolved unless its own check has comparable coverage", () => {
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
    [[second, "secret-leak"]],
  );
  assert.deepEqual(diff.unverified, [baseline.findings[0], baseline.findings[2]]);
  assert.deepEqual(diff.coverageGaps?.slice(0, 1), latest.findings);
  const rendered = renderDiff(diff);
  assert.match(rendered, /Unverified Gitleaks coverage/);
  assert.match(rendered, /gitignore-holes comparison unverified/);
});

const workflowDrift = {
  repo: first,
  category: "workflow-drift",
  builtinCheck: "workflow-drift",
  detail: "fixture workflow missing",
  severity: "low",
} as const;
const workflowWitness = { repo: first, check: "workflow-drift", scope } as const;

it("records comparable absence for a positively attributed built-in finding", () => {
  const before = { ...report([workflowDrift]), builtinChecks: [workflowWitness] };
  const after = { ...report([], [], later), builtinChecks: [workflowWitness] };
  const diff = diffReports(before, after);
  assert.deepEqual(diff.removed, before.findings);
  assert.equal(diff.unverified, undefined);
  assert.equal(diff.coverageGaps, undefined);
  assert.match(renderDiff(diff), /ABSENT IN COMPARABLE SCAN/);
  assert.doesNotMatch(renderDiff(diff), /FIXED/);
});

it("requires both exact witnesses, comparable chronology and readable reports", () => {
  const before: PrescanReport = { ...report([workflowDrift]), builtinChecks: [workflowWitness] };
  const after: PrescanReport = { ...report([], [], later), builtinChecks: [workflowWitness] };
  const cases: [string, PrescanReport, PrescanReport][] = [
    ["legacy baseline", report([workflowDrift]), after],
    ["skipped check", before, report([], [], later)],
    [
      "wrong check",
      before,
      { ...after, builtinChecks: [{ ...workflowWitness, check: "audit-gap" }] },
    ],
    ["wrong repo", before, { ...after, builtinChecks: [{ ...workflowWitness, repo: second }] }],
    [
      "changed scope",
      before,
      { ...after, builtinChecks: [{ ...workflowWitness, scope: history }] },
    ],
    ["duplicate witness", before, { ...after, builtinChecks: [workflowWitness, workflowWitness] }],
    ["overlap", { ...before, finishedAt: later }, after],
    ["broken findings file", before, { ...after, readGap: "partial" }],
  ];
  for (const [label, baseline, latest] of cases) {
    const diff = diffReports(baseline, latest);
    assert.deepEqual(diff.removed, [], label);
    assert.deepEqual(diff.unverified, baseline.findings, label);
    assert.equal(diff.coverageGaps?.[0]?.category, "prescan-check-coverage", label);
    assert.doesNotMatch(renderDiff(diff), /No drift/, label);
  }
  const overlapping = diffReports({ ...before, finishedAt: later }, after);
  assert.match(overlapping.coverageGaps?.[0]?.detail ?? "", /starting after the baseline/);
});

it("requires a SHA-256 scope even if two malformed witness strings agree", () => {
  const builtinChecks = [{ ...workflowWitness, scope: "invalid" }];
  const before = { ...report([workflowDrift]), builtinChecks };
  const after = { ...report([], [], later), builtinChecks };
  const diff = diffReports(before, after);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, before.findings);
});

it("keeps a built-in coverage failure as a diagnostic and rejects conflicting witnesses", () => {
  const before = { ...report([workflowDrift]), builtinChecks: [workflowWitness] };
  const after = { ...report([], [], later), builtinChecks: [workflowWitness] };
  const failure: PrescanFinding = {
    repo: first,
    timestamp: later,
    category: "prescan-check-coverage",
    builtinCheck: "workflow-drift",
    severity: "info",
    detail: "workflow observation unavailable",
    evidenceStatus: "unavailable",
    didNotRun: true,
  };
  const baselineFailure = { ...before, findings: [...before.findings, failure] };
  const latestFailure = { ...after, findings: [failure, failure] };
  for (const diff of [diffReports(baselineFailure, after), diffReports(before, latestFailure)]) {
    assert.deepEqual(diff.added, []);
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, before.findings);
    assert.equal(diff.coverageGaps?.length, 1);
  }
  assert.deepEqual(diffReports(before, latestFailure).coverageGaps, [failure]);
});

it("does not borrow built-in coverage for a legacy or unattributed plugin finding", () => {
  const { builtinCheck: _, ...legacy } = workflowDrift;
  const before = {
    ...report([legacy, { ...workflowDrift, category: "plugin-output", detail: "fixture plugin" }]),
    builtinChecks: [workflowWitness],
  };
  const after = { ...report([], [], later), builtinChecks: [workflowWitness] };
  const diff = diffReports(before, after);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, before.findings);
  assert.equal(diff.coverageGaps?.length, 1);
  assert.match(diff.coverageGaps?.[0]?.detail ?? "", /no verified built-in check/);
});

it("does not report no drift for an unresolved plugin finding with no known check", () => {
  const previous = report([{ ...leak, category: "fixture-plugin" }]);
  const diff = diffReports(previous, report([], [], later));
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, previous.findings);
  assert.equal(diff.coverageGaps, undefined);
  assert.match(renderDiff(diff), /Prior findings unresolved: 1/);
  assert.doesNotMatch(renderDiff(diff), /No drift/);
});

it("keeps attributed and untagged observations with identical finding details separate", () => {
  const { builtinCheck: _, ...untagged } = workflowDrift;
  const before = { ...report([workflowDrift, untagged]), builtinChecks: [workflowWitness] };
  const after = { ...report([], [], later), builtinChecks: [workflowWitness] };
  const diff = diffReports(before, after);
  assert.deepEqual(diff.removed, before.findings.slice(0, 1));
  assert.deepEqual(diff.unverified, before.findings.slice(1));

  const latestPlugin = report([untagged], [], later);
  const skippedBuiltin = diffReports(before, latestPlugin);
  assert.deepEqual(skippedBuiltin.unchanged, latestPlugin.findings);
  assert.deepEqual(skippedBuiltin.unverified, before.findings.slice(0, 1));
  assert.deepEqual(skippedBuiltin.removed, []);
});

it("carries a visible legacy finding into an attributed report without counting a regression", () => {
  const { builtinCheck: _, ...legacy } = workflowDrift;
  const before = report([legacy]);
  const after = report([workflowDrift], [], later);
  const diff = diffReports(before, after);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.unchanged, after.findings);
  assert.deepEqual(diff.removed, []);
  assert.equal(diff.unverified, undefined);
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

it("keeps npm findings unresolved only in the repo with unavailable npm coverage", () => {
  const otherNpmFinding = {
    ...npmAuditFinding,
    repo: second,
    detail: "1 high vulnerability in the second project",
  };
  const baseline = report([npmAuditFinding, otherNpmFinding, leak], [sameRepo], now, [
    npmWitness,
    otherNpmWitness,
  ]);
  const latest = report([npmAuditUnavailable], [sameRepo], later, [otherNpmWitness]);
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.unverified, baseline.findings.slice(0, 1));
  assert.deepEqual(diff.removed, baseline.findings.slice(1));
  assert.deepEqual(diff.coverageGaps, latest.findings);
  const rendered = renderDiff(diff);
  assert.match(rendered, /Unverified npm audit coverage/);
  assert.match(rendered, /Prior findings unresolved: 1/);
});

it("leaves an npm finding unresolved without comparable coverage on both sides", () => {
  const baseline = report([npmAuditFinding], [], now, [npmWitness]);
  const latest = report([], [], later, [npmWitness]);
  const noCoverage = report([], [], later);
  const excludedRepo = report([], [], later, [otherNpmWitness]);
  const replacedLock = report([], [], later, [{ ...npmWitness, lockfile: "npm-shrinkwrap.json" }]);
  const sameTime = report([], [], now, [npmWitness]);
  const legacyBaseline = report([npmAuditFinding]);
  for (const [before, after] of [
    [baseline, noCoverage],
    [baseline, excludedRepo],
    [baseline, replacedLock],
    [baseline, sameTime],
    [legacyBaseline, latest],
  ]) {
    const diff = diffReports(before, after);
    assert.deepEqual(diff.removed, []);
    assert.deepEqual(diff.unverified, before.findings);
    assert.equal(diff.coverageGaps?.[0]?.repo, first);
    assert.match(renderDiff(diff), /Unverified npm audit coverage/);
  }
});

it("keeps npm audit errors as coverage gaps and keeps known findings in the diff", () => {
  const baseline = report([npmAuditFinding], [], now, [npmWitness]);
  const knownPositive = {
    ...npmAuditFinding,
    detail: "a different high finding from partial output",
  };
  const failure = {
    repo: first,
    category: "npm-audit-error",
    detail: "npm audit did not verify the complete registry request",
    severity: "medium",
  } as const;
  const latest = report([knownPositive, failure], [], later, [npmWitness]);
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added, latest.findings.slice(0, 1));
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, baseline.findings);
  assert.deepEqual(diff.coverageGaps, latest.findings.slice(1));
});

it("keeps npm and Gitleaks coverage gaps independent in the same repo", () => {
  const baseline = report([npmAuditFinding, leak], [sameRepo]);
  const latest = report([incomplete, npmAuditUnavailable], [], later);
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, baseline.findings);
  assert.deepEqual(diff.coverageGaps, latest.findings);
  const rendered = renderDiff(diff);
  assert.match(rendered, /Unverified Gitleaks coverage/);
  assert.match(rendered, /Unverified npm audit coverage/);
  assert.doesNotMatch(rendered, /No drift/);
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
  await writePrescanReportPair(overlap, "\n", paired, "2026-06-10T00:00:00.000Z", {
    startedAt: "2026-06-08T00:00:00.000Z",
  });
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

it("does not use a saved coverage companion when the findings contain duplicate JSON fields", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "prescan-jsonl-ambiguity-"));
  t.after(() => rmTemp(dir));
  const path = join(dir, "latest.jsonl");
  const kept = { ...npmAuditFinding, timestamp: later };
  const ambiguous = `{${JSON.stringify(workflowDrift).slice(1, -1)},"severity":"info","timestamp":"${later}"}`;
  assert.ok(
    await writePrescanReportPair(
      path,
      JSON.stringify(kept) + "\n" + ambiguous + "\n",
      [],
      "2026-06-09T00:01:00.000Z",
      { builtinChecks: [workflowWitness] },
    ),
  );

  const latest = await loadReport(path);
  assert.deepEqual(latest.findings, [kept]);
  assert.equal(latest.readGap, "partial");
  assert.equal(latest.builtinChecks, undefined);
  const baseline = { ...report([workflowDrift]), builtinChecks: [workflowWitness] };
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, baseline.findings);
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
