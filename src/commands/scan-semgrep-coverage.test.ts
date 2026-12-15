import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { rmTemp } from "../temp-cleanup.test-support.js";
import type { ScannerRun } from "../scanners.js";
import { SARIF_REPORTED_SEMGREP_MARKS_PROPERTY } from "../semgrep-reported-marks.js";
import { makeFixture, scan, toml, tool } from "./scan.test-support.js";

const emptySarif =
  '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep"}},"results":[]}]}';
const emptyNative = '{"version":"1.183.0","results":[],"errors":[],"paths":{"scanned":[]}}';

function pairedTool(fixture: ReturnType<typeof makeFixture>, native: string, sarif: string): void {
  tool(
    fixture,
    "semgrep",
    `
report=
while [ "$#" -gt 0 ]; do
  if [ "$1" = --sarif-output ]; then shift; report="$1"; fi
  shift
done
if [ -n "$report" ]; then
  printf '%s' '${sarif}' > "$report"
  printf '%s' '${native}'
else
  printf '%s' '${sarif}'
fi`,
  );
}

it(
  "refuses a required Semgrep run with no scanned files",
  { skip: process.platform === "win32" },
  async () => {
    const fixture = makeFixture();
    try {
      toml(
        fixture,
        '[scan]\ndelegates=["semgrep"]\n[governance.scan]\nrequired_scanners=["semgrep"]\n',
      );
      pairedTool(fixture, emptyNative, emptySarif);
      const result = await scan(fixture, ["--strict", "--json"], {
        KIT_SEMGREP_CONFIG: "./rules.yml",
      });
      const report = JSON.parse(result.stdout) as { runs: ScannerRun[] };
      assert.equal(result.exitCode, 1, result.stdout + result.stderr);
      assert.equal(report.runs[0]?.status, "not-applicable");
    } finally {
      await rmTemp(fixture.dir);
    }
  },
);

it(
  "emits an active finding and separate unverified mark in both scan formats",
  { skip: process.platform === "win32" },
  async (t) => {
    const fixture = makeFixture();
    t.after(() => rmTemp(fixture.dir));
    toml(
      fixture,
      '[scan]\ndelegates=["semgrep"]\n[governance.scan]\nrequired_scanners=["semgrep"]\n',
    );
    writeFileSync(join(fixture.dir, "sample.js"), "const value = 1;\n");
    const native = JSON.stringify({ results: [], errors: [], paths: { scanned: ["sample.js"] } });
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep" } },
          results: [
            {
              ruleId: "fixture-rule",
              level: "error",
              message: { text: "Synthetic finding" },
              suppressions: [{ kind: "inSource", justification: "Inert report reason" }],
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "sample.js" },
                    region: { startLine: 1, startColumn: 1 },
                  },
                },
              ],
            },
          ],
        },
      ],
    });
    pairedTool(fixture, native, sarif);
    const env = { KIT_SEMGREP_CONFIG: "./rules.yml" };
    const result = await scan(fixture, ["--strict", "--json"], env);
    assert.equal(result.exitCode, 1, result.stdout + result.stderr);
    const report = JSON.parse(result.stdout);
    const run = report.runs.find((row: ScannerRun) => row.id === "semgrep");
    const marks = [
      {
        status: "unverified",
        sourceEvidence: {
          status: "located",
          locations: [{ file: "sample.js", line: 1, pattern: "fixture-rule" }],
        },
      },
    ];
    assert.equal(run?.status, "ran");
    assert.deepEqual(run?.reportedMarks, marks);
    assert.equal(report.findings.length, 1);
    const exported = await scan(fixture, ["--strict", "--sarif"], env);
    assert.equal(exported.exitCode, 1, exported.stdout + exported.stderr);
    const [sarifRun] = JSON.parse(exported.stdout).runs;
    assert.equal(sarifRun.results.length, 1);
    assert.equal(sarifRun.results[0].suppressions, undefined);
    assert.deepEqual(sarifRun.properties[SARIF_REPORTED_SEMGREP_MARKS_PROPERTY], marks);
    assert.doesNotMatch(exported.stdout, /Inert report reason/);
  },
);

it(
  "keeps a Semgrep finding and its extra location when the primary line is past the file end",
  { skip: process.platform === "win32" },
  async (t) => {
    const fixture = makeFixture();
    t.after(() => rmTemp(fixture.dir));
    toml(
      fixture,
      '[scan]\ndelegates=["semgrep"]\n[governance.scan]\nrequired_scanners=["semgrep"]\n',
    );
    writeFileSync(join(fixture.dir, "sample.js"), "const value = 1;\n");
    const native = JSON.stringify({ results: [], errors: [], paths: { scanned: ["sample.js"] } });
    const labels = { file: "sample.js", pattern: "fixture-rule" };
    const result = {
      ruleId: labels.pattern,
      level: "error",
      message: { text: "Ordinary fixture finding" },
      suppressions: [{ kind: "inSource" }],
      locations: [
        {
          physicalLocation: { artifactLocation: { uri: labels.file }, region: { startLine: 2 } },
        },
        {
          physicalLocation: { artifactLocation: { uri: labels.file }, region: { startLine: 1 } },
        },
      ],
    };
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "Semgrep" } }, results: [result] }],
    });
    pairedTool(fixture, native, sarif);
    const run = await scan(fixture, ["--strict", "--json"], { KIT_SEMGREP_CONFIG: "./rules.yml" });
    assert.equal(run.exitCode, 1, run.stdout + run.stderr);
    const report = JSON.parse(run.stdout);
    const scanner = report.runs.find((row: ScannerRun) => row.id === "semgrep");
    assert.equal(scanner?.status, "partial");
    assert.equal(report.scannerGate.ok, false);
    assert.equal(report.findings.length, 1);
    assert.deepEqual(report.findings[0].sourceEvidence, {
      status: "located",
      locations: [{ ...labels, line: 1 }],
      reported: [labels],
    });
    assert.deepEqual(report.findings[0].findingSources, [
      { severity: "high", evidence: { status: "invalid", reported: [labels] } },
    ]);
    assert.deepEqual(scanner?.reportedMarks, [
      { status: "unverified", sourceEvidence: { status: "missing", reported: [labels] } },
    ]);
  },
);
