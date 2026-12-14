import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { loadAskCommands, matchAskCommand } from "./gate-ask-policy.js";

const CLI = resolve(import.meta.dirname, "cli.js");

function runGateBash(
  cwd: string,
  command: string,
  extraArgs: string[] = [],
  extraEnv: Record<string, string | undefined> = {},
) {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of [
    "CI",
    "KIT_NON_INTERACTIVE",
    "CLAUDE_CODE_HEADLESS",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
  ]) {
    delete env[k];
  }
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return spawnSync(process.execPath, [CLI, "gate-bash", ...extraArgs], {
    cwd,
    env,
    input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    encoding: "utf8",
  });
}

describe("matchAskCommand and loadAskCommands", () => {
  it("matches prefixes across pipelines and strips env assignments", () => {
    const patterns = ["terraform apply", "kubectl delete"];
    assert.equal(matchAskCommand("terraform apply -auto-approve", patterns), "terraform apply");
    assert.equal(
      matchAskCommand("echo ok && AWS_PROFILE=prod terraform apply", patterns),
      "terraform apply",
    );
    assert.equal(matchAskCommand("kubectl get pods", patterns), null);
    assert.equal(matchAskCommand("terraform-docs markdown .", patterns), null);
  });

  it("loads [policy].ask_commands and fails closed on invalid TOML setting the key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ask-cfg-"));
    try {
      assert.deepEqual(await loadAskCommands(dir), []);
      writeFileSync(join(dir, ".kit.toml"), '[policy]\nask_commands = ["terraform apply"]\n');
      assert.deepEqual(await loadAskCommands(dir), ["terraform apply"]);
      writeFileSync(join(dir, ".kit.toml"), "[policy]\nask_commands = 123\n");
      assert.equal(await loadAskCommands(dir), "config-error");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("gate-bash live ADR-0010 ask wiring", () => {
  it("emits native Claude ask envelope, exits 0, and appends hashed audit row", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ask-e2e-"));
    try {
      writeFileSync(join(dir, ".kit.toml"), '[policy]\nask_commands = ["make release"]\n');
      const res = runGateBash(dir, "make release --tag=v1.2.3");
      assert.equal(res.status, 0, res.stderr);
      const out = JSON.parse(res.stdout.trim()) as {
        hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string };
      };
      assert.equal(out.hookSpecificOutput.permissionDecision, "ask");
      assert.match(out.hookSpecificOutput.permissionDecisionReason, /make release/);
      const audit = readFileSync(join(dir, ".kit-audit.jsonl"), "utf8");
      assert.match(audit, /"operation":"gate-ask"/);
      assert.match(audit, /"command_hash":"sha256:/);
      assert.ok(!audit.includes("--tag=v1.2.3"), "raw command args must not leak into audit log");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("downgrades ask to fail-closed deny in headless CI and unsupported harnesses", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ask-deny-"));
    try {
      writeFileSync(join(dir, ".kit.toml"), '[policy]\nask_commands = ["make release"]\n');
      const ciRes = runGateBash(dir, "make release", [], { CI: "true" });
      assert.equal(ciRes.status, 2);
      assert.match(ciRes.stderr, /no person can be asked here/);

      const clineRes = runGateBash(dir, "make release", ["--format=cline"]);
      assert.equal(clineRes.status, 0);
      const clineOut = JSON.parse(clineRes.stdout.trim()) as {
        cancel: boolean;
        errorMessage: string;
      };
      assert.equal(clineOut.cancel, true);
      assert.match(clineOut.errorMessage, /no person can be asked here/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps hard deny rules as deny even when also listed in [policy].ask_commands", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ask-tight-"));
    try {
      writeFileSync(
        join(dir, ".kit.toml"),
        '[policy]\nask_commands = ["git push", "terraform apply"]\n',
      );
      const pushRes = runGateBash(dir, "git push --force origin main");
      assert.equal(pushRes.status, 2);
      assert.equal(pushRes.stdout.trim(), "");
      const tfRes = runGateBash(dir, "terraform apply -auto-approve");
      assert.equal(tfRes.status, 2);
      assert.equal(tfRes.stdout.trim(), "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
