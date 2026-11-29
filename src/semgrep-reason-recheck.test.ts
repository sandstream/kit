import assert from "node:assert/strict";
import { it } from "node:test";
import { attachSemgrepReasons, semgrepReasonRequestSchema } from "./semgrep-reason-recheck.js";
import { semgrepReportedMark } from "./semgrep-reported-marks.js";

it("keeps the mark active when the retained profile is unsupported", async (t) => {
  const mark = semgrepReportedMark("sample.ts", 2, "fixture.rule");
  const saved = [process.env.KIT_SEMGREP_REASON_SNAPSHOT, process.env.KIT_READ_ONLY];
  process.env.KIT_SEMGREP_REASON_SNAPSHOT = "missing-fixture";
  process.env.KIT_READ_ONLY = "1";
  t.after(() => {
    for (const [i, key] of ["KIT_SEMGREP_REASON_SNAPSHOT", "KIT_READ_ONLY"].entries()) {
      const value = saved[i];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  const args = ["scan", "--config", "rules.yml", "--no-rewrite-rule-ids"];
  assert.deepEqual(await attachSemgrepReasons(process.cwd(), args, [{ mark }], true), [
    { ...mark, reasonEvidence: { status: "unverified", cause: "unsupported-profile" } },
  ]);
  assert.equal(
    semgrepReasonRequestSchema.safeParse({ root: process.cwd(), targets: [] }).success,
    false,
  );
});
