import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkStandards, complexityKey, type GeneralScan } from "./check-standards.js";
import { scan } from "./standards-javascript.test-support.js";
import { DEEP_FIXTURE } from "./standards-structure-fixture.test-support.js";
import { frozenStructure, structureMetricKey } from "./standards-structure.js";

function generalScan(findings: GeneralScan["complexity"]["findings"]): GeneralScan {
  return {
    complexity: { findings, didNotRun: false, engines: "typescript" },
    duplication: { report: { percentage: 0, pairs: [] }, didNotRun: false },
    size: { findings: [], didNotRun: false },
    suppressions: { findings: [], didNotRun: false },
  };
}

const row = (results: Awaited<ReturnType<typeof checkStandards>>, prefix: string) =>
  results.find((r) => r.name.startsWith(prefix));

describe("standards — nesting depth and cognitive complexity rows", () => {
  const measured = scan(DEEP_FIXTURE);
  const deep = measured.findings.find((f) => f.fn === "deep")!;

  it("fails a function nested six deep under --enforce, though its CCN is within limits", async () => {
    assert.equal(measured.didNotRun, false, measured.issue);
    assert.ok(deep.ccn <= 15);
    const results = await checkStandards({ scan: generalScan(measured.findings), enforce: true });
    assert.equal(row(results, "complexity")?.status, "pass");
    const nesting = row(results, "nesting depth");
    assert.equal(nesting?.status, "fail");
    assert.deepEqual(nesting?.files, ["input.ts :: deep (nesting depth 6)"]);
    const cognitive = row(results, "cognitive complexity");
    assert.equal(cognitive?.status, "fail");
    assert.deepEqual(cognitive?.files, ["input.ts :: deep (cognitive complexity 21)"]);
  });

  it("holds a frozen body at its value and fails it when it rises", async () => {
    const key = complexityKey({ ...deep, file: "input.ts" });
    const baseline = {
      nestingMetrics: [structureMetricKey(key, "nesting", 6)],
      cognitiveMetrics: [structureMetricKey(key, "cognitive", 20)],
    };
    const results = await checkStandards({
      scan: generalScan(measured.findings),
      enforce: true,
      baseline,
    });
    assert.equal(row(results, "nesting depth")?.status, "warn");
    assert.equal(row(results, "cognitive complexity")?.status, "fail");
  });

  it("adds no rows for a scan the TypeScript engine did not measure", async () => {
    const results = await checkStandards({
      scan: generalScan([{ file: "a.py", fn: "f", ccn: 3, length: 9 }]),
    });
    assert.equal(results.length, 4);
    assert.equal(row(results, "nesting depth"), undefined);
  });

  it("reads the highest frozen value and ignores other metrics", () => {
    const frozen = frozenStructure(["k|nesting=5", "k|nesting=7", "k|cognitive=30"], "nesting");
    assert.deepEqual([...frozen], [["k", 7]]);
  });
});
