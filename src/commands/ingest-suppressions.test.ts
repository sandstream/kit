import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { createCliContractFixture } from "../cli-contract.test-support.js";

it("reports unreasoned SARIF suppressions and keeps the findings visible", (t) => {
  const fixture = createCliContractFixture();
  t.after(() => fixture.cleanup());
  const input = {
    runs: [
      {
        tool: { driver: { name: "fixture" } },
        results: [
          { ruleId: "missing-reason", level: "error", suppressions: [{ status: "accepted" }] },
          {
            ruleId: "with-reason",
            suppressions: [{ status: "accepted", justification: "Synthetic private reason" }],
          },
        ],
      },
    ],
  };
  writeFileSync(join(fixture.cwd, "report.json"), JSON.stringify(input));
  const result = fixture.run(["ingest", "sarif", "report.json", "--json"]);
  assert.equal(result.status, 0, result.stderr);
  const value = JSON.parse(result.stdout);
  assert.equal(value.count, 1);
  assert.equal(value.findings[0].name, "fixture: missing-reason");
  assert.equal(value.suppressed, 1);
  assert.equal(value.unjustifiedSuppressions, 1);
  assert.match(result.stderr, /1 SARIF result\(s\) kept/);
  assert.doesNotMatch(result.stdout + result.stderr, /Synthetic private reason/);
});
