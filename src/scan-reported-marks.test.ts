import assert from "node:assert/strict";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { toSarif } from "./sbom.js";
import { SCANNERS, runScanners } from "./scanners.js";
import {
  SARIF_REPORTED_SEMGREP_MARKS_PROPERTY,
  semgrepReportedMark,
} from "./semgrep-reported-marks.js";

const mark = semgrepReportedMark("src/fixture.ts", 8, "fixture.rule");

it("keeps observed local Semgrep marks on the scanner outcome even when coverage is partial", async () => {
  const scanners = SCANNERS.filter(({ id }) => id === "semgrep" || id === "snyk");
  const report = {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "fixture" } }, results: [] }],
  };
  const { merged, runs } = await runScanners(
    {
      resolve: async () => "/fixture/scanner",
      run: async () => ({
        ok: true,
        exitCode: 0,
        stdout: JSON.stringify(report),
        reportedMarks: [mark],
        evidence: { status: "partial", reportGap: "partial", reason: "Incomplete fixture" },
      }),
      hasEnv: () => true,
      detect: () => true,
    },
    scanners,
  );
  const semgrep = runs.find(({ id }) => id === "semgrep");
  assert.equal(semgrep?.status, "partial");
  assert.deepEqual(semgrep?.reportedMarks, [mark]);
  assert.equal(runs.find(({ id }) => id === "snyk")?.reportedMarks, undefined);
  assert.deepEqual(merged, []);
});

it("exports observations beside SARIF findings without creating an authorizing suppression", () => {
  const findings = [
    {
      category: "exposure" as const,
      name: "fixture.rule",
      detail: "Fixture finding",
      status: "fail" as const,
      sourceEvidence: mark.sourceEvidence,
    },
  ];
  const exported = JSON.stringify(toSarif(findings, true, undefined, undefined, [mark]));
  const raw = JSON.parse(exported);
  assert.deepEqual(raw.runs[0].properties[SARIF_REPORTED_SEMGREP_MARKS_PROPERTY], [mark]);
  assert.equal(raw.runs[0].results[0].ruleId, "fixture.rule");
  assert.equal(raw.runs[0].results[0].suppressions, undefined);
  const imported = ingestStrict("sarif", exported);
  assert.deepEqual(imported, ingestStrict("sarif", JSON.stringify(toSarif(findings, true))));
  assert.ok(imported.ok);
  assert.equal(imported.findings[0].status, "fail");
  assert.equal(imported.suppressed, undefined);
});
