import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { protectionDriftLines, weakened, type ProtectionState } from "./protection-drift.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const state = (rules: ProtectionState["rules"], off: string[] = []): ProtectionState => ({
  at: "2026-01-02T03:04:05.000Z",
  rules,
  off,
});
const rule = (forbids: string, values: string[] = []) => ({ forbids, values });

describe("protection drift: what counts as weaker", () => {
  const before = state({
    "gate.claude-code.gate-bash": rule("x"),
    "protected-paths.github": rule("x", [".github/", "scripts/"]),
    "profile.scope.egress": rule("x", ["a.example"]),
    "config.governance.agent.max_calls": rule("limit max_calls = 100 is"),
    "config.supply_chain.min_release_age_days": rule("min_release_age_days = 14"),
  });
  it("names each weaker rule", () => {
    const now = state(
      {
        "protected-paths.github": rule("x", [".github/"]),
        "profile.scope.egress": rule("x", ["a.example", "b.example"]),
        "config.governance.agent.max_calls": rule("limit max_calls = 900 is"),
        "config.supply_chain.min_release_age_days": rule("min_release_age_days = 1"),
      },
      ["approvals off: Codex x"],
    );
    assert.deepEqual(weakened(before, now), [
      "approvals off: Codex x",
      "gate.claude-code.gate-bash: no longer in force",
      "protected-paths.github: no longer lists scripts/",
      "profile.scope.egress: now also allows b.example",
      "config.governance.agent.max_calls: 100 is now 900",
      "config.supply_chain.min_release_age_days: 14 is now 1",
    ]);
  });
  it("is quiet when nothing changed or a rule got stricter", () => {
    const now = state({
      ...before.rules,
      "protected-paths.github": rule("x", [".github/", "scripts/", "docs/"]),
      "profile.scope.egress": rule("x", []),
      "config.governance.agent.max_calls": rule("limit max_calls = 10 is"),
      "new.rule": rule("y"),
    });
    assert.deepEqual(weakened(before, now), []);
    assert.deepEqual(weakened(state({}, ["sandbox off: x"]), state({})), []);
  });
});

describe("protection drift: between two sessions", () => {
  let dir = "";
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-drift-"));
    mkdirSync(join(dir, "repo", ".codex"), { recursive: true });
    mkdirSync(join(dir, "home"));
  });
  afterEach(() => rmTemp(dir));

  it("records first, reports a change once, then is quiet", async () => {
    const run = () => protectionDriftLines(join(dir, "repo"), join(dir, "home"));
    const codex = (text: string) => writeFileSync(join(dir, "repo", ".codex", "config.toml"), text);
    codex('approval_policy = "on-request"\n');
    assert.deepEqual(await run(), []);
    codex('approval_policy = "never"\n');
    const lines = await run();
    assert.equal(lines.length, 1);
    assert.match(lines[0]!, /weaker since \d{4}-\d\d-\d\d \d\d:\d\d UTC: approvals off: Codex/);
    assert.deepEqual(await run(), []);
  });
  it("says so when it cannot compare", async () => {
    const lines = await protectionDriftLines(join(dir, "missing"), join(dir, "home"));
    assert.match(lines[0]!, /could not compare/);
  });
});
