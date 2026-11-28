import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { readPrescanReportPair, writePrescanReportPair } from "./security-prescan-coverage-io.js";
import { loadReport, type PrescanFinding } from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const startedAt = "2026-11-28T12:00:00.000Z";
const observedAt = "2026-11-28T12:00:05.000Z";
const repo = "/synthetic/project";
const positive = {
  timestamp: observedAt,
  repo,
  category: "npm-audit",
  severity: "high",
  detail: "Fixture dependency advisory",
  remediation: "Update the fixture dependency",
  hasFindings: true,
} satisfies PrescanFinding;
const label = { file: "package-lock.json", pattern: "fixture-advisory" };
const packageMetadata = {
  severity: "high",
  package: { ecosystem: "npm", name: "fixture", version: "1.2.3" },
} as const;
const locatedFinding = {
  ...packageMetadata,
  evidence: { status: "located", locations: [{ ...label, line: 7 }] },
};
const reportedFinding = {
  ...packageMetadata,
  evidence: { status: "missing", reported: [label] },
};
const invalidFinding = {
  ...packageMetadata,
  evidence: { status: "invalid", reported: [label] },
};

function reportPath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-prescan-saved-sources-"));
  t.after(() => rmTemp(dir));
  return join(dir, "report.jsonl");
}

function jsonl(...rows: unknown[]): string {
  return rows.map((row) => JSON.stringify(row) + "\n").join("");
}

async function readRows(t: TestContext, ...rows: unknown[]) {
  const path = reportPath(t);
  writeFileSync(path, jsonl(...rows));
  return loadReport(path);
}

it("keeps the positive row when declared finding sources have the wrong shape", async (t) => {
  const report = await readRows(t, { ...positive, findingSources: locatedFinding });
  assert.equal(report.readGap, "partial");
  assert.equal(report.findings.length, 1);
  const [{ findingSources, ...row }] = report.findings;
  assert.deepEqual(row, positive);
  assert.equal(findingSources?.length ?? 0, 0);
});

it("retains safe source metadata and labels when a declared location is invalid", async (t) => {
  const corrupt = {
    ...packageMetadata,
    evidence: {
      status: "located",
      locations: [
        { ...label, line: 0 },
        { file: "unsafe\npath.json", pattern: "unsafe\nrule", line: 4 },
      ],
      reported: [label],
    },
  };
  const report = await readRows(t, {
    ...positive,
    findingSources: [locatedFinding, corrupt],
    expectedReportedFindingCount: 2,
  });

  assert.equal(report.readGap, "partial");
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].hasFindings, true);
  assert.equal(report.findings[0].severity, positive.severity);
  assert.deepEqual(report.findings[0].findingSources, [locatedFinding, invalidFinding]);
});

it("withholds verified coverage when the saved source count disagrees", async (t) => {
  const path = reportPath(t);
  const bytes = jsonl({
    ...positive,
    findingSources: [reportedFinding],
    expectedReportedFindingCount: 2,
  });
  const sidecar = await writePrescanReportPair(
    path,
    bytes,
    [{ repo, scope: "a".repeat(64), history: "b".repeat(64) }],
    observedAt,
    {
      startedAt,
      npmAudit: [{ repo, lockfile: "package-lock.json" }],
      bumblebee: [{ repo, catalog: "c".repeat(64) }],
      builtinChecks: [{ repo, check: "tracked-secret-files", scope: "d".repeat(64) }],
    },
  );
  assert.ok(sidecar);
  assert.equal((await readPrescanReportPair(path)).coverageStatus, "verified");

  const report = await loadReport(path);
  assert.equal(report.readGap, "partial");
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].hasFindings, true);
  assert.deepEqual(report.findings[0].findingSources, [reportedFinding]);
  assert.equal(report.gitleaksCoverage, undefined);
  assert.equal(report.npmAuditCoverage, undefined);
  assert.equal(report.bumblebeeCoverage, undefined);
  assert.equal(report.builtinChecks, undefined);
});

it("accepts legacy and producer-declared report-only evidence in saved findings", async (t) => {
  const { hasFindings: _hasFindings, ...legacy } = positive;
  const rows = [
    legacy,
    { ...positive, findingSources: [reportedFinding] },
    {
      ...positive,
      findingSources: [locatedFinding, invalidFinding],
      expectedReportedFindingCount: 2,
    },
  ];
  const report = await readRows(t, ...rows);
  assert.equal(report.readGap, undefined);
  assert.deepEqual(report.findings, rows);
});

it("marks an explicit positive without a source as partial", async (t) => {
  const report = await readRows(t, { ...positive, evidenceStatus: "complete" });
  assert.equal(report.readGap, "partial");
  assert.deepEqual(report.findings, [{ ...positive, evidenceStatus: "partial" }]);
});

it("retains a positive from an older saved report that claims empty coverage", async (t) => {
  const row = { ...positive, findingSources: [reportedFinding] };
  const report = await readRows(t, { ...row, evidenceStatus: "complete-empty" });
  assert.equal(report.readGap, "partial");
  assert.deepEqual(report.findings, [
    { ...row, evidenceStatus: "partial", evidenceConflict: "complete-empty-with-findings" },
  ]);
});
