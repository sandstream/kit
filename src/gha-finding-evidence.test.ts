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
