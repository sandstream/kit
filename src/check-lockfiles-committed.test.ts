import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkLockfilesCommitted } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("reports all observed manifests for an ecosystem with no tracked lockfile", async (t) => {
  const target = mkdtempSync(join(tmpdir(), "kit-git-manifests-"));
  t.after(() => rmTemp(target));
  execFileSync("git", ["init", "-q"], { cwd: target });
  writeFileSync(join(target, "Pipfile"), "[packages]\n");
  writeFileSync(join(target, "pyproject.toml"), "[project]\n");

  const [result] = await checkLockfilesCommitted(target);
  assert.ok(result);
  const finding = securityCheckToJson(result);
  assert.equal(finding.status, "fail");
  assert.equal(finding.scanIncomplete, undefined);
  assert.deepEqual(finding.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [
      { file: "pyproject.toml", pattern: "lockfile-missing-from-git-index" },
      { file: "Pipfile", pattern: "lockfile-missing-from-git-index" },
    ],
  });
});

it("keeps a Git inspection failure separate from a confirmed lockfile finding", async (t) => {
  const target = mkdtempSync(join(tmpdir(), "kit-git-index-unavailable-"));
  t.after(() => rmTemp(target));
  writeFileSync(join(target, "Cargo.toml"), "[package]\n");

  const [result] = await checkLockfilesCommitted(target);
  assert.ok(result);
  const finding = securityCheckToJson(result);
  assert.equal(finding.status, "warn");
  assert.equal(finding.didNotRun, true);
  assert.equal(finding.evidenceStatus, "unavailable");
  assert.equal(finding.hasFindings, undefined);
  assert.equal(finding.findingSources, undefined);
});
