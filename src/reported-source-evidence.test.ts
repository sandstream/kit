import assert from "node:assert/strict";
import { it } from "node:test";
import { collectSourceEvidence, reportedSourceEvidence } from "./reported-source-evidence.js";

it("requires a complete safe position before producing located evidence", () => {
  assert.deepEqual(reportedSourceEvidence(undefined), { status: "missing" });
  assert.deepEqual(reportedSourceEvidence({ file: "example.ts", pattern: "lint/example" }), {
    status: "invalid",
  });
  assert.deepEqual(
    reportedSourceEvidence({ file: "example.ts", line: 0, pattern: "lint/example" }),
    { status: "invalid" },
  );
  assert.deepEqual(
    reportedSourceEvidence({ file: "example.ts", line: 2, pattern: "lint/\u0000example" }),
    { status: "invalid" },
  );
});

it("keeps invalid evidence visible if no repeated record has a valid position", () => {
  assert.deepEqual(collectSourceEvidence([]), { status: "missing" });
  assert.deepEqual(collectSourceEvidence([{ status: "invalid" }, { status: "missing" }]), {
    status: "invalid",
  });
});
