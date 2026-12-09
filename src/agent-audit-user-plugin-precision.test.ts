/**
 * Plugin rows say what kit knows. Measured in kit-public on 2026-12-04: 22 "secret in plugin file"
 * rows at fail/critical, every one a generic `key: '...'` or `NAME=...` match in a plugin's docs or
 * tests (kit-health's `key: 'run-osv-scanner (deps)'`, superpowers' variable names), each telling
 * the reader "a plugin file is loaded into every session". A generic match in a plugin file is now
 * a medium warning that says it is often an example; a known token shape stays critical, and a
 * user's own skill keeps the failure.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { runUserAgentAudit, surfaceRows } from "./agent-audit-user.js";
import { installedHome } from "./agent-user-plugins.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { SecurityCheckResult } from "./security-types.js";

const secretRow = (rows: SecurityCheckResult[]): SecurityCheckResult => {
  const row = rows.find((r) => r.name.startsWith("secret in "));
  assert.ok(row, "a secret row");
  return row;
};
const GENERIC = "await ui.find({ key: 'run-osv-scanner (deps)' })\n";
// Built at runtime so this file holds no token-shaped literal.
const TOKEN = `const token = "${"ghp"}_${"a1B2".repeat(9)}"\n`;

describe("surfaceRows: a generic match in a plugin file is a warning", () => {
  it("warns, at medium, and says it is often an example", () => {
    const row = secretRow(
      surfaceRows("vendorx@official: tests/band.test.ts", "plugin file", GENERIC),
    );
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /often a documentation or test example/);
    assert.doesNotMatch(row.suggestion ?? "", /every session/);
  });

  it("keeps a known token shape critical, in a plugin file too", () => {
    const row = secretRow(surfaceRows("vendorx@official: README.md", "plugin file", TOKEN));
    assert.equal(row.status, "fail");
    assert.equal(row.severity, "critical");
  });

  it("keeps the failure for the user's own skill", () => {
    const row = secretRow(surfaceRows("~/.claude/skills/x/SKILL.md", "user skill", GENERIC));
    assert.equal(row.status, "fail");
  });
});

describe("runUserAgentAudit: instruction rows in a plugin say when the agent reads them", () => {
  it("does not claim every session for a plugin's markdown", () => {
    const home = installedHome();
    const root = mkdtempSync(join(tmpdir(), "kit-plugin-precision-root-"));
    try {
      const rows = runUserAgentAudit(root, home).filter(
        (r) => r.name.startsWith("instruction finding in ") && r.name.includes("vendorx@official"),
      );
      assert.ok(rows.length > 0, "the fixture plugin's instruction is found");
      for (const r of rows) {
        assert.match(r.detail ?? "", /an agent reads it when it uses the plugin/);
        assert.doesNotMatch(r.detail ?? "", /every agent session/);
      }
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });
});
