import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readGateProbeRecords } from "../gate-probe.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const DIST = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(DIST, "cli.js");
const GATE = join(DIST, "gate.js");

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv, input?: string) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, input, encoding: "utf8", env });
}

function runGate(args: string[], cwd: string, env: NodeJS.ProcessEnv, payload: unknown) {
  return spawnSync(process.execPath, [GATE, ...args], {
    cwd,
    input: JSON.stringify(payload),
    encoding: "utf8",
    env,
  });
}

describe("kit gate-test CLI end-to-end", () => {
  it("refuses Claude Code, Codex and Antigravity payloads and records refusal with context", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-test-cli-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      const proofFile = join(home, ".kit", "gate-proofs.jsonl");
      mkdirSync(join(repo, ".agents"), { recursive: true });
      const baseEnv = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        KIT_GATE_PROOF_FILE: proofFile,
        KIT_NO_UPDATE_CHECK: "1",
        KIT_AUDIT_ANCHOR: "0",
        CLAUDE_CONFIG_DIR: "",
        CLAUDE_PROJECT_DIR: "",
        CODEX_HOME: "",
      };
      const cases = [
        {
          name: "claude-code",
          args: ["gate-bash"],
          env: { ...baseEnv, CLAUDE_PROJECT_DIR: repo, CLAUDE_CONFIG_DIR: join(home, "cl") },
          payload: (cmd: string) => ({
            hook_event_name: "PreToolUse",
            tool_name: "Bash",
            tool_input: { command: cmd },
            permission_mode: "default",
            session_id: "s1",
          }),
          expectExit: 2,
        },
        {
          name: "codex",
          args: ["gate-bash"],
          env: { ...baseEnv, CODEX_HOME: join(home, "cx") },
          payload: (cmd: string) => ({
            hook_event_name: "PreToolUse",
            tool_name: "Bash",
            tool_input: { command: cmd },
            turn_id: "t1",
            session_id: "s2",
          }),
          expectExit: 2,
        },
        {
          name: "antigravity",
          args: ["gate-bash", "--format", "antigravity"],
          env: baseEnv,
          payload: (cmd: string) => ({
            toolCall: { name: "run_command", args: { CommandLine: cmd, Cwd: repo } },
            conversationId: "c1",
          }),
          expectExit: 0,
        },
      ];
      for (const c of cases) {
        const issued = JSON.parse(runCli(["gate-test", "issue", "--json"], repo, c.env).stdout);
        const gated = runGate(c.args, repo, c.env, c.payload(issued.command));
        assert.equal(gated.status, c.expectExit, `${c.name}: ${gated.stderr}`);
        if (c.name === "antigravity") {
          assert.equal(JSON.parse(gated.stdout).decision, "deny");
        }
        const ok = runCli(["gate-test", "verify", issued.code, "--json"], repo, c.env);
        assert.equal(ok.status, 0, ok.stderr);
        const parsed = JSON.parse(ok.stdout);
        assert.equal(parsed.ok, true);
        assert.equal(parsed.refusal.harness, c.name);
        const reused = runCli(["gate-test", "verify", issued.code, "--json"], repo, c.env);
        assert.notEqual(reused.status, 0);
        assert.equal(JSON.parse(reused.stdout).status, "reused");
      }
    } finally {
      rmTemp(dir);
    }
  });
});

describe("kit gate-test without a firing hook", () => {
  it("reports did not fire and exits non-zero without a hook, and never accepts config alone", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-test-unwired-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      const proofFile = join(home, ".kit", "gate-proofs.jsonl");
      mkdirSync(join(repo, ".claude"), { recursive: true });
      writeFileSync(
        join(repo, ".claude", "settings.json"),
        JSON.stringify({
          hooks: {
            PreToolUse: [
              { matcher: "Bash", hooks: [{ type: "command", command: "kit gate-bash" }] },
            ],
          },
        }),
      );
      const env = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        KIT_GATE_PROOF_FILE: proofFile,
        KIT_NO_UPDATE_CHECK: "1",
        KIT_AUDIT_ANCHOR: "0",
      };
      const issued = JSON.parse(runCli(["gate-test", "issue", "--json"], repo, env).stdout);
      const before = runCli(["gate-test", "verify", issued.code, "--json"], repo, env);
      assert.notEqual(before.status, 0);
      assert.equal(JSON.parse(before.stdout).status, "no-refusal");
      const ran = runCli(["gate-test", "fire", issued.code], repo, env);
      assert.notEqual(ran.status, 0);
      assert.match(ran.stderr + ran.stdout, /gate did not fire/i);
      const after = runCli(["gate-test", "verify", issued.code, "--json"], repo, env);
      assert.notEqual(after.status, 0);
      assert.equal(JSON.parse(after.stdout).status, "did-not-fire");
      assert.ok(
        readGateProbeRecords(proofFile).some(
          (r) => r.event === "did-not-fire" && r.code === issued.code,
        ),
      );
      const st = runCli(["gate-test", "status", "--json", "--read-only"], repo, env);
      assert.equal(st.status, 0, st.stderr);
      assert.ok(JSON.parse(st.stdout).entries.some((e: { works: boolean }) => e.works === false));
    } finally {
      rmTemp(dir);
    }
  });
});
