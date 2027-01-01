import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  detectProbeContext,
  fingerprintHookFiles,
  fingerprintSettingsFolder,
  gateProbeRefusal,
  issueGateProbe,
  parseGateProbeCode,
  readGateProbeRecords,
  recordGateProbeDidNotFire,
  recordGateProbeRefusal,
  verifyAndConsumeGateProof,
  verifyGateProof,
} from "./gate-probe.js";
import { decideBashGate } from "./install-gate.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CODE = "kp_0123456789abcdef0123456789abcdef";

describe("parseGateProbeCode and gateProbeRefusal", () => {
  it("recognises only kit's exact gate-test fire command with a valid code", () => {
    assert.equal(parseGateProbeCode(`kit gate-test fire ${CODE}`), CODE);
    assert.equal(parseGateProbeCode(`"$HOME/.kit/bin/kit" gate-test fire ${CODE}`), CODE);
    assert.equal(parseGateProbeCode(`npx sandstream-kit gate-test fire ${CODE}`), CODE);
    assert.equal(parseGateProbeCode(`node dist/cli.js gate-test fire ${CODE}`), CODE);
    assert.equal(gateProbeRefusal(`kit gate-test fire ${CODE}`)?.refusal, "gate-fire proof");
  });

  it("recognises wrapped, chained, redirected and env-prefixed probe commands", async () => {
    for (const cmd of [
      `( kit gate-test fire ${CODE}\n)`,
      `{ kit gate-test fire ${CODE}\n}`,
      `true && kit gate-test fire ${CODE}`,
      `kit gate-test fire ${CODE} && echo ok`,
      `kit gate-test fire ${CODE} | cat`,
      `kit gate-test fire ${CODE} > out.txt`,
      // The command runs with these too, and would then report a wired gate as one that did not fire.
      `kit gate-test fire ${CODE} --json`,
      `kit gate-test fire ${CODE} --json 2>&1`,
      `env FOO=1 kit gate-test fire ${CODE}`,
      `if true; then\nkit gate-test fire ${CODE}\nfi`,
    ]) {
      assert.equal(parseGateProbeCode(cmd), CODE, cmd);
      assert.equal(gateProbeRefusal(cmd)?.refusal, "gate-fire proof", cmd);
    }
    const both = await decideBashGate(`kit gate-test fire ${CODE} && git push --force`);
    assert.equal(both.block, true);
    assert.notEqual(both.refusal, "gate-fire proof");
  });

  it("ignores non-probe, malformed and data-only heredoc commands", () => {
    for (const cmd of [
      `echo kit gate-test fire ${CODE}`,
      `kit gate-test issue`,
      `kit gate-test verify ${CODE}`,
      `kit gate-test fire not-a-valid-code`,
      `kit gate-test fire $(echo ${CODE})`,
      `cat <<'EOF'\nkit gate-test fire ${CODE}\nEOF`,
    ]) {
      assert.equal(parseGateProbeCode(cmd), null, cmd);
      assert.equal(gateProbeRefusal(cmd), null, cmd);
    }
  });
});

describe("detectProbeContext", () => {
  it("detects Claude Code, Codex and Antigravity harnesses and config folders", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-probe-ctx-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      mkdirSync(join(repo, ".agents"), { recursive: true });
      mkdirSync(home, { recursive: true });
      const claude = detectProbeContext({
        payload: { hook_event_name: "PreToolUse", permission_mode: "default" },
        cwd: repo,
        home,
        env: { CLAUDE_CONFIG_DIR: join(home, "custom-claude") },
        kitVersion: "7.16.0",
      });
      assert.equal(claude.harness, "claude-code");
      assert.equal(claude.config_folder, join(home, "custom-claude"));
      assert.equal(claude.folder, realpathSync.native(repo));
      const codex = detectProbeContext({
        payload: { hook_event_name: "PreToolUse", turn_id: "t1" },
        cwd: repo,
        home,
        env: { CODEX_HOME: join(home, "custom-codex") },
        kitVersion: "7.16.0",
      });
      assert.equal(codex.harness, "codex");
      assert.equal(codex.config_folder, join(home, "custom-codex"));
      const agy = detectProbeContext({
        format: "antigravity",
        payload: { toolCall: { name: "run_command", args: { CommandLine: "x" } } },
        cwd: repo,
        home,
        env: {},
        kitVersion: "7.16.0",
      });
      assert.equal(agy.harness, "antigravity");
      assert.equal(agy.config_folder, join(realpathSync.native(repo), ".agents"));
    } finally {
      rmTemp(dir);
    }
  });
});

describe("detectProbeContext with separate config folders for both agents", () => {
  const env = { CODEX_HOME: "/work/codex", CLAUDE_CONFIG_DIR: "/work/claude" };
  const call = { hook_event_name: "PreToolUse", permission_mode: "default" };

  it("takes the agent from the payload, not from the variables that are set", () => {
    const claude = detectProbeContext({ payload: call, env });
    assert.equal(claude.harness, "claude-code");
    assert.equal(claude.config_folder, "/work/claude");
    const codex = detectProbeContext({ payload: { ...call, turn_id: "t1" }, env });
    assert.equal(codex.harness, "codex");
    assert.equal(codex.config_folder, "/work/codex");
  });
});

describe("verifyGateProof lifecycle", () => {
  it("accepts only an unexpired, unused recorded refusal and rejects wrong, expired, reused or unrefused codes", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-probe-life-"));
    try {
      const file = join(dir, "gate-proofs.jsonl");
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const issued = issueGateProbe({
        file,
        cwd: dir,
        kitVersion: "7.16.0",
        nowMs: t0,
        ttlSec: 60,
      });
      assert.equal(
        verifyGateProof(readGateProbeRecords(file), issued.code, t0 + 1000).status,
        "no-refusal",
      );
      assert.equal(
        verifyGateProof(readGateProbeRecords(file), CODE, t0 + 1000).status,
        "wrong-code",
      );
      recordGateProbeRefusal(issued.code, {
        file,
        format: "antigravity",
        payload: { toolCall: { name: "run_command", args: { CommandLine: issued.command } } },
        cwd: dir,
        home: dir,
        env: {},
        kitVersion: "7.16.0",
        nowMs: t0 + 5000,
      });
      assert.equal(
        verifyGateProof(readGateProbeRecords(file), issued.code, t0 + 61_000).status,
        "expired",
      );
      const first = verifyAndConsumeGateProof(issued.code, { file, nowMs: t0 + 10_000 });
      assert.equal(first.ok, true);
      assert.equal(first.status, "proved");
      assert.equal(first.refusal?.harness, "antigravity");
      const second = verifyAndConsumeGateProof(issued.code, { file, nowMs: t0 + 12_000 });
      assert.equal(second.ok, false);
      assert.equal(second.status, "reused");
      const unfired = issueGateProbe({
        file,
        cwd: dir,
        kitVersion: "7.16.0",
        nowMs: t0,
        ttlSec: 60,
      });
      recordGateProbeDidNotFire(unfired.code, {
        file,
        cwd: dir,
        home: dir,
        env: {},
        kitVersion: "7.16.0",
        nowMs: t0 + 2000,
      });
      const unfiredRes = verifyGateProof(readGateProbeRecords(file), unfired.code, t0 + 3000);
      assert.equal(unfiredRes.ok, false);
      assert.equal(unfiredRes.status, "did-not-fire");
    } finally {
      rmTemp(dir);
    }
  });
});

describe("fingerprintHookFiles and fingerprintSettingsFolder", () => {
  it("tracks regular, oversized, missing, and non-regular entries without throwing", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-probe-fp-"));
    try {
      const repo = join(dir, "repo");
      const cfg = join(dir, "cfg");
      const missingCfg = join(dir, "missing-cfg");
      const hookFile = join(repo, ".claude", "settings.json");
      const cfgFile = join(cfg, "settings.json");
      mkdirSync(join(repo, ".claude"), { recursive: true });
      mkdirSync(cfg, { recursive: true });

      const missingHook = fingerprintHookFiles("claude-code", repo, cfg);
      assert.equal(fingerprintHookFiles("claude-code", repo, cfg), missingHook);
      assert.ok(fingerprintSettingsFolder(missingCfg));

      writeFileSync(hookFile, '{"hooks":{"a":1}}\n');
      writeFileSync(cfgFile, '{"a":1}\n');
      const regularHook = fingerprintHookFiles("claude-code", repo, cfg);
      const regularCfg = fingerprintSettingsFolder(cfg);
      assert.notEqual(regularHook, missingHook);
      assert.equal(fingerprintSettingsFolder(cfg), regularCfg);

      writeFileSync(hookFile, '{"hooks":{"a":2}}\n');
      writeFileSync(cfgFile, '{"a":2}\n');
      assert.notEqual(fingerprintHookFiles("claude-code", repo, cfg), regularHook);
      assert.notEqual(fingerprintSettingsFolder(cfg), regularCfg);

      writeFileSync(hookFile, Buffer.alloc(262_145, "x"));
      const oversizedHook = fingerprintHookFiles("claude-code", repo, cfg);
      assert.notEqual(oversizedHook, missingHook);
      assert.notEqual(oversizedHook, regularHook);

      mkdirSync(join(cfg, "nested.json"), { recursive: true });
      assert.notEqual(fingerprintSettingsFolder(cfg), regularCfg);
    } finally {
      rmTemp(dir);
    }
  });
});
