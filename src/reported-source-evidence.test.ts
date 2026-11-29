import assert from "node:assert/strict";
import { it } from "node:test";
import {
  collectSourceEvidence,
  mergeSourceEvidence,
  reportedFindingLabels,
  reportedPositionOrLabels,
  reportedSourceEvidence,
} from "./reported-source-evidence.js";

it("keeps distinct reported files when repeat findings have no physical line", () => {
  const first = reportedFindingLabels("client/package-lock.json", "OSV-1");
  const second = reportedFindingLabels("server/package-lock.json", "OSV-1");
  assert.deepEqual(mergeSourceEvidence(first, second), {
    status: "missing",
    reported: [
      { file: "client/package-lock.json", pattern: "OSV-1" },
      { file: "server/package-lock.json", pattern: "OSV-1" },
    ],
  });
  assert.deepEqual(mergeSourceEvidence(first, first), first);
});

it("keeps safe labels for absent or rejected optional positions", () => {
  const labels = [{ file: "source.ts", pattern: "rule/example" }];
  assert.deepEqual(reportedPositionOrLabels("source.ts", undefined, "rule/example"), {
    status: "missing",
    reported: labels,
  });
  assert.deepEqual(reportedPositionOrLabels("source.ts", 0, "rule/example"), {
    status: "invalid",
    reported: labels,
  });
  assert.deepEqual(reportedPositionOrLabels("source.ts", 2, "rule/example"), {
    status: "located",
    locations: [{ ...labels[0], line: 2 }],
  });
});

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
