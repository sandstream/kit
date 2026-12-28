import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeHookEnvelope } from "./hook-envelope.js";

const cli = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
// Refused without a network call: the argument is not a package name kit can triage.
const BLOCKED = "npm install https://example.invalid/x.tgz";

/** An event as Grok Build's terminal UI documents it (docs.grok.com/build/features/hooks). */
const event = (toolName: string, toolInput: unknown) => ({
  hookEventName: "PreToolUse",
  sessionId: "s1",
  cwd: process.cwd(),
  workspaceRoot: process.cwd(),
  toolName,
  toolInput,
});

function gate(name: string, payload: unknown, args: string[] = []) {
  return spawnSync(process.execPath, [cli, name, ...args], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, KIT_OFFLINE: "1" },
  });
}

describe("the camelCase envelope of Grok Build's terminal UI", () => {
  it("gate-bash blocks an install carried in toolInput, in both formats kit wires", () => {
    for (const args of [[], ["--format", "cursor"]]) {
      const r = gate("gate-bash", event("Bash", { command: BLOCKED }), args);
      assert.equal(r.status, 2, `${args.join(" ")}: ${r.stdout}${r.stderr}`);
      assert.match(r.stderr, /BLOCKED/);
    }
  });

  it("gate-bash blocks it whatever the terminal calls its shell tool, and allows a plain command", () => {
    assert.equal(gate("gate-bash", event("a_shell_tool", { command: BLOCKED })).status, 2);
    assert.equal(gate("gate-bash", event("Bash", { command: "git status --short" })).status, 0);
  });

  it("gate-env blocks a plaintext secret written to an env file", () => {
    const content = `API_TOKEN=${"q7Zr2Lx9".repeat(5)}\n`;
    const write = { file_path: join(process.cwd(), ".env"), content };
    const r = gate("gate-env", event("Write", write));
    assert.equal(r.status, 2, r.stdout + r.stderr);
  });

  it("reads tool input sent as JSON text, and leaves text that is not JSON as it came", () => {
    const read = (toolInput: unknown) =>
      (normalizeHookEnvelope(event("Bash", toolInput)) as { tool_input: unknown }).tool_input;
    assert.deepEqual(read(JSON.stringify({ command: "ls" })), { command: "ls" });
    assert.equal(read("not json"), "not json");
  });

  it("keeps snake_case fields the harness sent, and every payload without toolInput", () => {
    const both = { tool_name: "Bash", tool_input: { command: "a" }, toolInput: { command: "b" } };
    assert.deepEqual(normalizeHookEnvelope(both), both);
    const copilot = { toolName: "bash", toolArgs: '{"command":"ls"}' };
    for (const p of [copilot, { command: "ls" }, {}, null, "text", [1]]) {
      assert.equal(normalizeHookEnvelope(p), p);
    }
  });
});
