import assert from "node:assert/strict";
import { it } from "node:test";
import { workflowFindingSource } from "./gha-finding-evidence.js";

it("keeps distinct workflow lines and avoids duplicating the directory prefix", () => {
  const file = ".github/workflows/build.yml";
  const pattern = "gha-rule";
  assert.deepEqual(workflowFindingSource(file, pattern, "low", [5, 5, 10]), {
    severity: "low",
    evidence: {
      status: "located",
      locations: [5, 10].map((line) => ({ file, line, pattern })),
    },
  });
});

it("reports the file and rule without inventing a line", () => {
  assert.deepEqual(workflowFindingSource("build.yml", "gha-rule", "medium", []), {
    severity: "medium",
    evidence: {
      status: "missing",
      reported: [{ file: ".github/workflows/build.yml", pattern: "gha-rule" }],
    },
  });
});

it("uses repo-relative POSIX spelling for Windows-form workflow paths", () => {
  const source = workflowFindingSource(
    ".github\\workflows\\build.yml",
    "gha-rule",
    "medium",
    [0, 5],
  );
  assert.deepEqual(source.evidence, {
    status: "located",
    locations: [{ file: ".github/workflows/build.yml", line: 5, pattern: "gha-rule" }],
  });
});

it("keeps a safe workflow file and rule when no supplied line is usable", () => {
  const source = workflowFindingSource("build.yml", "gha-rule", "medium", [0, 1.5]);
  assert.deepEqual(source.evidence, {
    status: "invalid",
    reported: [{ file: ".github/workflows/build.yml", pattern: "gha-rule" }],
  });
});

it("reports only the rule when the workflow path is outside scope or ambiguous", () => {
  const files = [
    "/tmp/build.yml",
    "C:\\project\\.github\\workflows\\build.yml",
    "C:build.yml",
    "\\\\host\\share\\build.yml",
    "../build.yml",
    ".github/workflows/nested/../build.yml",
    ".github\\workflows\\.. \\build.yml",
    "other/build.yml",
    "build\u0000.yml",
  ];
  for (const file of files) {
    const source = workflowFindingSource(file, "gha-rule", "medium", [5]);
    assert.deepEqual(source.evidence, { status: "invalid", reported: [{ pattern: "gha-rule" }] });
  }
});
