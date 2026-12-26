import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  enforceTightenOnly,
  hashAskCommand,
  resolveGateAskReply,
  supportsNativeAsk,
} from "./gate-ask.js";

describe("ADR-0010: ask is deny without an interactive harness channel", () => {
  it("denies fail-closed on harnesses without a measured ask channel and in headless/CI runs", () => {
    for (const fmt of ["codex", "cursor", "gemini", "cline", "unknown"]) {
      const reply = resolveGateAskReply({
        command: "terraform destroy",
        reason: "irreversible action",
        format: fmt,
        env: {},
      });
      assert.equal(reply.outcome, "deny", `expected deny for format=${fmt}`);
      assert.match(reply.reason, /no person can be asked here/);
      if (fmt !== "cline") assert.equal(reply.exitCode, 2);
    }
    const headless = resolveGateAskReply({
      command: "terraform destroy",
      reason: "irreversible action",
      format: "claude",
      env: { CI: "true" },
    });
    assert.equal(headless.outcome, "deny");
    assert.equal(headless.exitCode, 2);
    assert.match(headless.reason, /no person can be asked here/);
    assert.equal(supportsNativeAsk("claude", { CLAUDE_CODE_HEADLESS: "1" }), null);
  });
});

describe("ADR-0010: project config cannot loosen deny to ask", () => {
  it("enforces tighten-only lattice (allow < ask < deny)", () => {
    assert.equal(enforceTightenOnly("deny", "ask"), "deny");
    assert.equal(enforceTightenOnly("deny", "allow"), "deny");
    assert.equal(enforceTightenOnly("ask", "allow"), "ask");
    assert.equal(enforceTightenOnly("allow", "ask"), "ask");
    assert.equal(enforceTightenOnly("allow", "deny"), "deny");
    assert.equal(enforceTightenOnly("ask", "deny"), "deny");

    const blocked = resolveGateAskReply({
      command: "rm -rf /",
      reason: "destructive",
      format: "claude",
      baseOutcome: "deny",
      configuredOutcome: "ask",
      env: {},
    });
    assert.equal(blocked.outcome, "deny");
    assert.equal(blocked.exitCode, 2);
  });
});

describe("ADR-0010: native ask wire envelopes and command hashing", () => {
  it("emits native ask JSON for interactive Claude Code, Copilot CLI, and Antigravity", () => {
    const claude = resolveGateAskReply({
      command: "deploy prod",
      reason: "production deploy",
      format: "claude",
      env: {},
    });
    assert.equal(claude.outcome, "ask");
    assert.equal(claude.exitCode, 0);
    assert.equal(JSON.parse(claude.stdout!).hookSpecificOutput.permissionDecision, "ask");

    const copilot = resolveGateAskReply({
      command: "deploy prod",
      reason: "production deploy",
      format: "copilot",
      env: {},
    });
    assert.equal(JSON.parse(copilot.stdout!).permissionDecision, "ask");

    const agy = resolveGateAskReply({
      command: "deploy prod",
      reason: "production deploy",
      format: "antigravity",
      env: {},
    });
    assert.equal(JSON.parse(agy.stdout!).decision, "ask");
    assert.match(hashAskCommand("deploy prod"), /^sha256:[0-9a-f]{64}$/);
  });
});
