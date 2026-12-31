import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { decisionLines } from "./hook-decisions.js";

// The marks themselves are tested against real checkouts in share-review.test.ts.
it("says nothing about shared decisions in a project that has none", () => {
  const root = mkdtempSync(join(tmpdir(), "kit-hook-decisions-"));
  try {
    assert.deepEqual(decisionLines(root, []), []);
  } finally {
    rmTemp(root);
  }
});
