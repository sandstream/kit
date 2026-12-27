import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AuditOutcome, Severity } from "./advisory-baseline.js";
import { checkManagerAudit, managerAuditRow } from "./check-manager-audit.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ID = "GHSA-2222-3333-4444";
const outcome = (severity: Severity, more: Partial<AuditOutcome> = {}): AuditOutcome => ({
  manager: "pnpm",
  advisories: [{ id: ID, package: "left", severity, title: "t" }],
  evidenceStatus: "complete",
  ...more,
});

describe("dependency audit of pnpm, Yarn and Bun projects", () => {
  it("fails on high and critical as npm does, and passes below that", () => {
    const critical = managerAuditRow(outcome("critical"));
    assert.deepEqual([critical.status, critical.severity], ["fail", "critical"]);
    assert.match(critical.detail, /1 critical, 0 high advisories: left \(GHSA-2222/);
    assert.equal(managerAuditRow(outcome("high")).severity, "high");
    assert.equal(managerAuditRow(outcome("moderate")).status, "pass");
    assert.equal(managerAuditRow(outcome("high"), new Set([ID.toLowerCase()])).status, "pass");
  });

  it("does not call an audit that could not run clean, and keeps what a partial one found", () => {
    const failed = { error: "no answer", evidenceStatus: "missing" as const };
    const row = managerAuditRow(outcome("high", { ...failed, advisories: [] }));
    assert.deepEqual([row.status, row.didNotRun], ["skip", true]);
    assert.match(row.detail, /could not run \(no answer\)/);
    assert.equal(managerAuditRow(outcome("high", failed)).status, "fail");
  });

  it("answers only for a project with one of their lockfiles", async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-manager-audit-"));
    t.after(() => rmTemp(root));
    writeFileSync(join(root, "package.json"), "{}");
    assert.equal(await checkManagerAudit(root, 1000), null);
    writeFileSync(join(root, "yarn.lock"), "not a lockfile");
    assert.equal((await checkManagerAudit(root, 1000))?.name, "yarn audit");
  });
});
