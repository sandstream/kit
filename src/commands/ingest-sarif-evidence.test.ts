import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { createCliContractFixture } from "../cli-contract.test-support.js";

const nestedLocation = { file: "nested.ts", line: 8, pattern: "scanner/rule" };
const rulelessLocation = { file: "ruleless.ts", line: 9 };
const reportLabel = { file: "package-lock.json", pattern: "synthetic-advisory" };
const packageIdentity = { ecosystem: "npm", name: "fixture", version: "1.0.0" };

function importSources(t: TestContext, sources: unknown[]) {
  const fixture = createCliContractFixture();
  t.after(() => fixture.cleanup());
  const input = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "fixture" } },
        results: [
          {
            ruleId: "scanner/rule",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "outer.ts" },
                  region: { startLine: 3 },
                },
              },
            ],
            properties: { "sandstreamKit/findingSources": sources },
          },
        ],
      },
    ],
  };
  writeFileSync(join(fixture.cwd, "report.sarif"), JSON.stringify(input));
  const result = fixture.run(["ingest", "sarif", "report.sarif", "--json"]);
  assert.equal(result.status, 0, result.stderr);
  const imported = JSON.parse(result.stdout);
  assert.equal(imported.count, 1);
  assert.equal(imported.coverage, "partial");
  assert.equal(imported.reportGap, "malformed");
  assert.equal(imported.findings[0].status, "fail");
  return imported.findings[0];
}

it("keeps validated SARIF location and package evidence when other nested evidence is malformed", (t) => {
  const primary = { severity: "high", package: packageIdentity, revision: "cafedead".repeat(5) };
  const finding = importSources(t, [
    {
      ...primary,
      evidence: {
        status: "located",
        locations: [
          nestedLocation,
          { ...nestedLocation, file: "bad.ts", line: 0 },
          rulelessLocation,
        ],
        reported: [reportLabel, null],
      },
    },
    { evidence: { status: "missing", reported: [{ pattern: "other-rule" }] } },
    { package: { ...packageIdentity, version: 3 }, evidence: { status: "missing" } },
  ]);
  assert.deepEqual(finding.sourceEvidence, {
    status: "located",
    locations: [{ file: "outer.ts", line: 3, pattern: "scanner/rule" }],
  });
  assert.deepEqual(finding.findingSources, [
    {
      ...primary,
      evidence: {
        status: "located",
        locations: [nestedLocation, rulelessLocation],
        reported: [reportLabel],
      },
    },
    { evidence: { status: "missing", reported: [{ pattern: "other-rule" }] } },
  ]);
});

it("preserves report labels without accepting contradictory or invalid physical coordinates", (t) => {
  const finding = importSources(t, [
    {
      package: packageIdentity,
      evidence: {
        status: "located",
        locations: [{ ...nestedLocation, line: 0 }],
        reported: [reportLabel],
      },
    },
    {
      evidence: {
        status: "missing",
        locations: [nestedLocation],
        reported: [{ pattern: "other-rule" }],
      },
    },
  ]);
  assert.deepEqual(finding.findingSources, [
    { package: packageIdentity, evidence: { status: "invalid", reported: [reportLabel] } },
    { evidence: { status: "invalid", reported: [{ pattern: "other-rule" }] } },
  ]);
});
