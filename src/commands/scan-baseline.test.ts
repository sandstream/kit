import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { BASELINE_FILE } from "../baseline.js";
import type { CliResult } from "../cli-run.test-support.js";
import { dedupKey, type MergedFinding, type ScannerRun } from "../scanners.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { grypeFindingTool, makeFixture, scan, toml, type Fixture } from "./scan.test-support.js";

const posix = {
  skip: process.platform === "win32" && "The Grype fixture uses a POSIX executable shell script",
};
const generated = "2026-11-28T00:00:00.000Z";

type ScanReport = {
  ok: boolean;
  findings: MergedFinding[];
  runs: ScannerRun[];
  suppressed: number;
  scannerGate: { ok: boolean };
  baselineIssue?: { status: "malformed" | "unsupported" | "unavailable"; detail: string };
};

function fixture(t: TestContext): Fixture {
  const f = makeFixture();
  t.after(() => rmTemp(f.dir));
  toml(f, '[scan]\ndelegates = ["grype"]\nexploit_intel = false\n');
  grypeFindingTool(f, "fixture-baseline-warning", "warning");
  return f;
}

function jsonReport(run: CliResult): ScanReport {
  assert.ok(run.stdout.trim(), run.stderr);
  return JSON.parse(run.stdout) as ScanReport;
}

function runFixtureScan(f: Fixture, ...flags: string[]): Promise<CliResult> {
  return scan(f, flags, {
    KIT_AUDIT_ANCHOR: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_NON_INTERACTIVE: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_READ_ONLY: "0",
  });
}

async function withoutBaseline(f: Fixture): Promise<ScanReport> {
  const run = await runFixtureScan(f, "--json");
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  const report = jsonReport(run);
  assert.equal(report.ok, true);
  assert.equal(report.suppressed, 0);
  assert.equal(report.findings.length, 1);
  assert.match(report.findings[0].name, /fixture-baseline-warning/);
  assert.equal(report.runs.find(({ id }) => id === "grype")?.status, "ran");
  assert.equal(Object.hasOwn(report, "baselineIssue"), false);
  return report;
}

function baseline(findings: unknown[]): string {
  return JSON.stringify({ version: 1, generated, categories: { scan: { findings } } }) + "\r\n";
}

it(
  "keeps baselineIssue absent on ordinary scans with absent or valid baselines",
  posix,
  async (t) => {
    const f = fixture(t);
    const unbased = await withoutBaseline(f);
    writeFileSync(join(f.dir, BASELINE_FILE), baseline([dedupKey(unbased.findings[0])]));
    const run = await runFixtureScan(f, "--json");
    assert.equal(run.exitCode, 0, run.stdout + run.stderr);
    const report = jsonReport(run);
    assert.equal(report.ok, true);
    assert.equal(report.suppressed, 1);
    assert.deepEqual(report.findings, []);
    assert.deepEqual(report.runs, unbased.runs);
    assert.equal(Object.hasOwn(report, "baselineIssue"), false);
  },
);

for (const broken of ["malformed JSON", "invalid nested finding entries"] as const) {
  it("keeps findings and refuses baseline use and update with " + broken, posix, async (t) => {
    const f = fixture(t);
    const unbased = await withoutBaseline(f);
    const path = join(f.dir, BASELINE_FILE);
    const bytes = Buffer.from(
      broken === "malformed JSON"
        ? "{ordinary invalid fixture\r\n"
        : baseline([dedupKey(unbased.findings[0]), false]),
    );
    writeFileSync(path, bytes);
    for (const flags of [[], ["--update-baseline"]]) {
      const run = await runFixtureScan(f, ...flags, "--json");
      assert.equal(run.exitCode, 1, run.stdout + run.stderr);
      const report = jsonReport(run);
      assert.equal(report.ok, false);
      assert.equal(report.suppressed, 0);
      assert.deepEqual(report.findings, unbased.findings);
      assert.deepEqual(report.runs, unbased.runs);
      assert.equal(report.scannerGate.ok, true);
      assert.ok(report.baselineIssue);
      assert.equal(report.baselineIssue.status, "malformed");
      assert.match(report.baselineIssue.detail, /\S/);
      if (flags.length) assert.match(run.stderr, /baseline/i);
      assert.deepEqual(readFileSync(path), bytes);
    }
  });
}

it(
  "keeps SARIF findings and reports a broken baseline as incomplete evidence",
  posix,
  async (t) => {
    const f = fixture(t);
    writeFileSync(join(f.dir, BASELINE_FILE), "{ordinary invalid fixture");
    const run = await runFixtureScan(f, "--sarif");
    assert.equal(run.exitCode, 1, run.stdout + run.stderr);
    const report = JSON.parse(run.stdout) as {
      runs: { properties?: { baselineIssue?: ScanReport["baselineIssue"] }; results: unknown[] }[];
    };
    assert.equal(report.runs.flatMap(({ results }) => results).length, 1);
    const issue = report.runs.find(({ properties }) => properties?.baselineIssue)?.properties
      ?.baselineIssue;
    assert.ok(issue);
    assert.equal(issue.status, "malformed");
    assert.match(issue.detail, /\S/);
  },
);
