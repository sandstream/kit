import assert from "node:assert/strict";
import { it } from "node:test";
import { semgrepReportedMark } from "./semgrep-reported-marks.js";

it("locates an unverified mark with the finding's scoped file, line and rule", () => {
  assert.deepEqual(semgrepReportedMark("src/fixture app.ts", 3, "local.example/rule"), {
    status: "unverified",
    sourceEvidence: {
      status: "located",
      locations: [{ file: "src/fixture app.ts", line: 3, pattern: "local.example/rule" }],
    },
  });
});

it("keeps only the safe rule when a mark has an external or ambiguous filename", () => {
  for (const file of [
    undefined,
    "/fixture/external.txt",
    "C:/fixture/external.txt",
    "~/fixture.txt",
    "file:///fixture.txt",
    "src/../fixture.txt",
    "src\\fixture.txt",
  ]) {
    assert.deepEqual(semgrepReportedMark(file, 3, "local.example"), {
      status: "unverified",
      sourceEvidence: { status: "missing", reported: [{ pattern: "local.example" }] },
    });
  }
});

it("keeps safe file and rule labels without making up a location", () => {
  assert.deepEqual(semgrepReportedMark("fixture.txt", 0, "local.example"), {
    status: "unverified",
    sourceEvidence: {
      status: "missing",
      reported: [{ file: "fixture.txt", pattern: "local.example" }],
    },
  });
  for (const rule of ["Unbound reason text", "r".repeat(257)]) {
    assert.deepEqual(semgrepReportedMark("fixture.txt", 3, rule), {
      status: "unverified",
      sourceEvidence: { status: "missing", reported: [{ file: "fixture.txt" }] },
    });
  }
});
