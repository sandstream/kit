import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installInstallGateAntigravity } from "./agent-gate-contracts.js";
import { antigravityGateLiveness } from "./gate-liveness-antigravity.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-agy-liveness-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("antigravity gate liveness: returns undefined when .agents/ is absent", () => {
  withTempDir((dir) => {
    assert.equal(antigravityGateLiveness(dir), undefined);
  });
});

it("antigravity gate liveness: warns when .agents/hooks.json is missing", () => {
  withTempDir((dir) => {
    mkdirSync(join(dir, ".agents"), { recursive: true });
    const row = antigravityGateLiveness(dir);
    assert.ok(row);
    assert.equal(row.status, "warn");
    assert.match(row.detail, /not wired/);
  });
});

it("antigravity gate liveness: warns when kit-install-gate is disabled", () => {
  withTempDir((dir) => {
    mkdirSync(join(dir, ".agents"), { recursive: true });
    writeFileSync(
      join(dir, ".agents", "hooks.json"),
      JSON.stringify({ "kit-install-gate": { enabled: false, PreToolUse: [] } }),
    );
    const row = antigravityGateLiveness(dir);
    assert.ok(row);
    assert.equal(row.status, "warn");
    assert.match(row.detail, /turned off/);
  });
});

it("antigravity gate liveness: passes when kit-install-gate is enabled for run_command", async () => {
  const dir = mkdtempSync(join(tmpdir(), "kit-agy-liveness-"));
  try {
    mkdirSync(join(dir, ".agents"), { recursive: true });
    await installInstallGateAntigravity(dir);
    const row = antigravityGateLiveness(dir);
    assert.ok(row);
    assert.equal(row.status, "pass");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
