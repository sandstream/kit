/**
 * Copilot CLI's install gate, through the compiled CLI: `kit agent-config` writes the `preToolUse`
 * hook Copilot documents, and `kit gate-bash --format copilot` answers a Copilot payload with
 * Copilot's deny (exit 2 plus `permissionDecision: "deny"`). Temporary project and HOME.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { createCliContractFixture } from "./cli-contract.test-support.js";
import {
  COPILOT_GATE_TIMEOUT_SEC,
  COPILOT_HOOK_FILE,
  copilotGateLivenessNote,
} from "./agent-gate-copilot.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

/** Copilot CLI's camelCase `preToolUse` payload for its `bash` tool (docs: toolName, toolArgs). */
const copilotPayload = (command: string, asString = false) =>
  JSON.stringify({
    sessionId: "s",
    timestamp: 1,
    cwd: ".",
    toolName: "bash",
    toolArgs: asString ? JSON.stringify({ command }) : { command },
  });

function project(t: { after: (fn: () => void) => void }, copilot: boolean) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-copilot-gate-")));
  t.after(() => rmTemp(dir));
  const root = join(dir, "p");
  const home = join(dir, "h");
  mkdirSync(root, { recursive: true });
  mkdirSync(home, { recursive: true });
  spawnSync("git", ["init", "-q", root]);
  if (copilot) {
    mkdirSync(join(root, ".github"), { recursive: true });
    writeFileSync(join(root, ".github", "copilot-instructions.md"), "# instructions\n");
  }
  const agentConfig = () =>
    spawnSync(process.execPath, [CLI, "agent-config", "--non-interactive"], {
      cwd: root,
      encoding: "utf-8",
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        CODEX_HOME: "",
        NO_COLOR: "1",
        KIT_NO_DOWNLOAD: "1",
        KIT_NO_UPDATE_CHECK: "1",
        KIT_AUDIT_ANCHOR: "0",
      },
      timeout: 120_000,
    });
  return { root, agentConfig };
}

type Hook = Record<string, unknown>;
const preToolUse = (root: string): Hook[] =>
  (
    JSON.parse(readFileSync(join(root, COPILOT_HOOK_FILE), "utf-8")) as {
      hooks: { preToolUse: Hook[] };
    }
  ).hooks.preToolUse;

describe("kit agent-config: Copilot CLI", () => {
  it("writes a preToolUse gate on the shell tools, idempotently, and names the fail-open timeout", (t) => {
    const { root, agentConfig } = project(t, true);
    const first = agentConfig();
    assert.equal(first.status, 0, first.stdout + first.stderr);
    assert.match(first.stdout, /timeouts are fail-open, even for preToolUse/);
    const doc = JSON.parse(readFileSync(join(root, COPILOT_HOOK_FILE), "utf-8")) as Hook;
    assert.equal(doc.version, 1);
    const [hook] = preToolUse(root);
    assert.equal(hook.type, "command");
    assert.equal(hook.matcher, "bash|powershell");
    assert.equal(hook.timeoutSec, COPILOT_GATE_TIMEOUT_SEC);
    assert.match(String(hook.bash), / gate-bash --format copilot$/);
    assert.equal(hook.powershell, `& ${String(hook.bash)}`);
    assert.match(copilotGateLivenessNote(root) ?? "", /fail-open/);

    // A hook someone else added to kit's file is kept; kit's own is not duplicated.
    const mine = { type: "command", bash: "./audit.sh", timeoutSec: 5 };
    const path = join(root, COPILOT_HOOK_FILE);
    writeFileSync(path, JSON.stringify({ version: 1, hooks: { preToolUse: [mine, hook] } }));
    assert.equal(agentConfig().status, 0);
    assert.deepEqual(preToolUse(root), [mine, hook]);
  });

  it("writes nothing for a project with no Copilot files", (t) => {
    const { root, agentConfig } = project(t, false);
    const r = agentConfig();
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(existsSync(join(root, COPILOT_HOOK_FILE)), false);
    assert.equal(copilotGateLivenessNote(root), null);
  });
});

describe("kit gate-bash --format copilot", () => {
  it("denies with exit 2 and Copilot's permissionDecision on stdout", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const r = fixture.run(
      ["gate-bash", "--format", "copilot"],
      copilotPayload('env -S "npm i gate-fixture"'),
    );
    assert.equal(r.status, 2, r.stdout + r.stderr);
    const verdict = JSON.parse(r.stdout) as Record<string, string>;
    assert.equal(verdict.permissionDecision, "deny");
    assert.match(verdict.permissionDecisionReason, /install-gate/);
  });

  it("reads toolArgs sent as a JSON string too", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const r = fixture.run(
      ["gate-bash", "--format", "copilot"],
      copilotPayload('env -S "npm i gate-fixture"', true),
    );
    assert.equal(r.status, 2, r.stdout + r.stderr);
  });

  it("allows a plain command with no output, Copilot's default behaviour", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const r = fixture.run(["gate-bash", "--format", "copilot"], copilotPayload("ls -la"));
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(r.stdout, "");
  });
});
