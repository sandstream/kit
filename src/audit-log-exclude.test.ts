import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { excludeAuditLog } from "./audit-log-exclude.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("excludeAuditLog", () => {
  it("keeps the log out of git, once, without changing a file of the project", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-exclude-"));
    t.after(() => rmTemp(dir));
    assert.equal(await excludeAuditLog(dir), false, "no repository");
    execFileSync("git", ["init", "-q"], { cwd: dir });
    assert.equal(await excludeAuditLog(dir), true);
    writeFileSync(join(dir, ".kit-audit.jsonl"), "{}\n");
    writeFileSync(join(dir, ".kit-audit.jsonl.lock.sqlite"), "");
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" });
    assert.equal(status, "");
    assert.equal(await excludeAuditLog(dir), false, "already ignored");
  });
});
