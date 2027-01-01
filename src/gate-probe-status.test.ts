import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  issueGateProbe,
  readGateProbeRecords,
  recordGateProbeDidNotFire,
  recordGateProbeRefusal,
} from "./gate-probe.js";
import {
  buildGateProofOverview,
  evaluateProofStaleness,
  formatGateProofOverview,
  GATE_PROOF_MAX_AGE_MS,
} from "./gate-probe-status.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function setupHarnessDirs(base: string) {
  const home = join(base, "home");
  const repo = join(base, "repo");
  const claudeCfg = join(home, "claude-cfg");
  const codexCfg = join(home, "codex-cfg");
  mkdirSync(join(repo, ".claude"), { recursive: true });
  mkdirSync(join(repo, ".agents"), { recursive: true });
  mkdirSync(claudeCfg, { recursive: true });
  mkdirSync(codexCfg, { recursive: true });
  writeFileSync(join(repo, ".claude", "settings.json"), '{"hooks":{}}\n');
  writeFileSync(join(claudeCfg, "settings.json"), '{"hooks":{}}\n');
  writeFileSync(join(codexCfg, "hooks.json"), '{"hooks":{}}\n');
  writeFileSync(join(repo, ".agents", "hooks.json"), '{"hooks":{}}\n');
  return { home, repo, claudeCfg, codexCfg, file: join(base, "gate-proofs.jsonl") };
}

describe("gate proof overview: configuration alone (step 1b)", () => {
  it("never reports works from configuration alone without a recorded refusal", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-1b-cfg-"));
    try {
      const { home, repo, claudeCfg, codexCfg, file } = setupHarnessDirs(dir);
      const env = { CLAUDE_CONFIG_DIR: claudeCfg, CODEX_HOME: codexCfg };
      const overview = buildGateProofOverview(readGateProbeRecords(file), {
        cwd: repo,
        home,
        env,
        currentKitVersion: "7.16.0",
        nowMs: Date.parse("2027-01-01T12:00:00.000Z"),
      });
      assert.ok(overview.entries.length >= 3, "lists configured harnesses in folder");
      for (const entry of overview.entries) {
        assert.equal(entry.works, false);
        assert.equal(entry.status, "never-proved");
        assert.equal(entry.configured, true);
        assert.equal(entry.last_proof_at, null);
      }
      const rendered = formatGateProofOverview(overview);
      assert.match(rendered, /never-proved/i);
      assert.doesNotMatch(rendered, /✓ proved/);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("gate proof overview: per agent and program (step 1b)", () => {
  it("groups last proof per agent and program with folder and settings folder, and marks did-not-fire", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-1b-grp-"));
    try {
      const { home, repo, claudeCfg, codexCfg, file } = setupHarnessDirs(dir);
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const envT3 = { CLAUDE_CONFIG_DIR: claudeCfg, CODEX_HOME: codexCfg, T3_CODE: "1" };
      const envTerm = {
        CLAUDE_CONFIG_DIR: claudeCfg,
        CODEX_HOME: codexCfg,
        TERM_PROGRAM: "Ghostty",
      };

      const p1 = issueGateProbe({ file, cwd: repo, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(p1.code, {
        file,
        payload: { hook_event_name: "PreToolUse", permission_mode: "default" },
        cwd: repo,
        home,
        env: envT3,
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });
      const p2 = issueGateProbe({ file, cwd: repo, kitVersion: "7.16.0", nowMs: t0 + 2000 });
      recordGateProbeDidNotFire(p2.code, {
        file,
        payload: { hook_event_name: "PreToolUse", turn_id: "t1" },
        cwd: repo,
        home,
        env: envTerm,
        kitVersion: "7.16.0",
        nowMs: t0 + 3000,
      });

      const overview = buildGateProofOverview(readGateProbeRecords(file), {
        cwd: repo,
        home,
        env: envT3,
        currentKitVersion: "7.16.0",
        nowMs: t0 + 5000,
      });
      const claudeT3 = overview.entries.find(
        (e) => e.harness === "claude-code" && e.program === "t3-code",
      );
      assert.equal(claudeT3?.status, "proved");
      assert.equal(claudeT3?.works, true);
      assert.equal(claudeT3?.config_folder, claudeCfg);
      assert.equal(claudeT3?.last_proof_at, new Date(t0 + 1000).toISOString());

      const codexGhostty = overview.entries.find(
        (e) => e.harness === "codex" && e.program === "ghostty",
      );
      assert.equal(codexGhostty?.status, "did-not-fire");
      assert.equal(codexGhostty?.works, false);
      assert.equal(codexGhostty?.config_folder, codexCfg);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("gate proof staleness: version and 7-day age (step 1c)", () => {
  it("goes stale when kit version changes or after 7 days", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-1c-ver-"));
    try {
      const { home, repo, claudeCfg, file } = setupHarnessDirs(dir);
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const env = { CLAUDE_CONFIG_DIR: claudeCfg, T3_CODE: "1" };
      const issued = issueGateProbe({ file, cwd: repo, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(issued.code, {
        file,
        payload: { hook_event_name: "PreToolUse", permission_mode: "default" },
        cwd: repo,
        home,
        env,
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });
      const rec = readGateProbeRecords(file).find((r) => r.event === "refused");
      assert.ok(rec && rec.event === "refused");
      assert.deepEqual(
        evaluateProofStaleness(rec, {
          currentKitVersion: "7.16.0",
          home,
          env,
          nowMs: t0 + 1000 + GATE_PROOF_MAX_AGE_MS - 1000,
        }),
        [],
      );
      assert.deepEqual(
        evaluateProofStaleness(rec, { currentKitVersion: "7.17.0", home, env, nowMs: t0 + 5000 }),
        ["kit-version-changed"],
      );
      assert.deepEqual(
        evaluateProofStaleness(rec, {
          currentKitVersion: "7.16.0",
          home,
          env,
          nowMs: t0 + 1000 + GATE_PROOF_MAX_AGE_MS + 1000,
        }),
        ["expired-7d"],
      );
    } finally {
      rmTemp(dir);
    }
  });
});

describe("gate proof staleness: hook file and settings folder (step 1c)", () => {
  it("goes stale when hook file or settings folder changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-proof-1c-files-"));
    try {
      const { home, repo, claudeCfg, file } = setupHarnessDirs(dir);
      const t0 = Date.parse("2027-01-01T12:00:00.000Z");
      const env = { CLAUDE_CONFIG_DIR: claudeCfg, T3_CODE: "1" };
      const issued = issueGateProbe({ file, cwd: repo, kitVersion: "7.16.0", nowMs: t0 });
      recordGateProbeRefusal(issued.code, {
        file,
        payload: { hook_event_name: "PreToolUse", permission_mode: "default" },
        cwd: repo,
        home,
        env,
        kitVersion: "7.16.0",
        nowMs: t0 + 1000,
      });
      const rec = readGateProbeRecords(file).find((r) => r.event === "refused");
      assert.ok(rec && rec.event === "refused");

      const otherCfg = join(home, "claude-other");
      mkdirSync(otherCfg, { recursive: true });
      assert.ok(
        evaluateProofStaleness(rec, {
          currentKitVersion: "7.16.0",
          home,
          env: { CLAUDE_CONFIG_DIR: otherCfg },
          nowMs: t0 + 5000,
        }).includes("settings-folder-changed"),
      );
      writeFileSync(join(claudeCfg, "mcp.json"), '{"servers":{}}\n');
      assert.ok(
        evaluateProofStaleness(rec, {
          currentKitVersion: "7.16.0",
          home,
          env,
          nowMs: t0 + 5000,
        }).includes("settings-folder-changed"),
      );
      writeFileSync(join(repo, ".claude", "settings.json"), '{"hooks":{"changed":true}}\n');
      assert.ok(
        evaluateProofStaleness(rec, {
          currentKitVersion: "7.16.0",
          home,
          env,
          nowMs: t0 + 5000,
        }).includes("hook-file-changed"),
      );
      const overview = buildGateProofOverview(readGateProbeRecords(file), {
        cwd: repo,
        home,
        env,
        currentKitVersion: "7.16.0",
        nowMs: t0 + 5000,
      });
      const entry = overview.entries.find((e) => e.harness === "claude-code");
      assert.equal(entry?.status, "stale");
      assert.equal(entry?.works, false);
    } finally {
      rmTemp(dir);
    }
  });
});
