import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readOsvReport } from "./osv-report.js";
import { observeOsvGoSources, readOsvProjectGoCoverage } from "./scan-osv-project-go-coverage.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

test("a newly created workspace cannot certify earlier Go module results", () => {
  const root = mkdtempSync(join(tmpdir(), "kit-osv-go-workspace-"));
  try {
    writeFileSync(join(root, "go.mod"), "module example.invalid/app\n\ngo 1.23.0\n");
    const plan = observeOsvGoSources(root, ["go.mod"]);
    const report = readOsvReport(
      JSON.stringify({
        results: [{ source: { type: "lockfile", path: "go.mod" }, packages: [] }],
      }),
    );
    assert.equal(readOsvProjectGoCoverage(plan, report), undefined);
    writeFileSync(join(root, "go.work"), "go 1.23.0\n\nuse .\n");
    const gap = readOsvProjectGoCoverage(plan, report);
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", /^go\.work:/);
  } finally {
    rmTemp(root);
  }
});
