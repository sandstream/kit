import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  observeOsvProjectLocks,
  readOsvProjectLock,
  remainsMissingOsvProjectLock,
} from "./scan-osv-project-lock-observation.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

test("distinguishes an absent sidecar from a source that appears during the scan", () => {
  const root = mkdtempSync(join(tmpdir(), "kit-osv-project-source-"));
  try {
    const plan = observeOsvProjectLocks(root, ["go.sum"]);
    assert.equal(remainsMissingOsvProjectLock(plan, "go.sum"), true);
    assert.equal(remainsMissingOsvProjectLock(plan, "go.work"), false);
    writeFileSync(join(root, "go.sum"), "a previously absent input\n");
    assert.equal(remainsMissingOsvProjectLock(plan, "go.sum"), false);
    assert.equal(readOsvProjectLock(plan, "go.sum"), undefined);
  } finally {
    rmTemp(root);
  }
});
