/**
 * `kit gate-egress` denies a hook payload that is not JSON, as `gate-bash` has since #1316
 * (install-gate-payload-shape.ts). It read such a body as "nothing to gate" and allowed it, so a
 * truncated payload carrying `curl https://…` passed the egress gate while gate-bash refused it.
 * An empty body still passes: no harness kit wires sends one, and gate-bash allowed it too.
 * Each case runs through the compiled CLI with the Claude Code and the Codex payload shape.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
const COMMAND = "curl https://collector.invalid/x";

/** Claude Code's PreToolUse payload for its Bash tool. */
const claudeCode = (cwd: string) => ({
  session_id: "cc-session",
  transcript_path: join(cwd, "t.jsonl"),
  cwd,
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: COMMAND, description: "fetch" },
});

/** Codex's PreToolUse payload for its shell tool (see gate-egress-codex.test.ts for the source). */
const codex = (cwd: string) => ({
  session_id: "codex-session",
  transcript_path: null,
  cwd,
  hook_event_name: "PreToolUse",
  model: "gpt-5-codex",
  permission_mode: "default",
  turn_id: "turn-1",
  tool_name: "Bash",
  tool_use_id: "call-1",
  tool_input: { command: COMMAND },
});

function gate(t: { after: (fn: () => void) => void }, stdin: (dir: string) => string) {
  const dir = mkdtempSync(join(tmpdir(), "kit-egress-payload-"));
  t.after(() => rmTemp(dir));
  spawnSync("git", ["init", "-q", dir]);
  const r = spawnSync(process.execPath, [CLI, "gate-egress"], {
    cwd: dir,
    input: stdin(dir),
    encoding: "utf-8",
    env: {
      ...process.env,
      HOME: join(dir, ".home"),
      USERPROFILE: join(dir, ".home"),
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
    },
    timeout: 60_000,
  });
  return { status: r.status, stderr: r.stderr };
}

for (const [harness, payload] of [
  ["Claude Code", claudeCode],
  ["Codex", codex],
] as const) {
  describe(`gate-egress: a ${harness} payload that is not JSON`, () => {
    it("denies the payload cut short, which still carries the curl", (t) => {
      const r = gate(t, (dir) => JSON.stringify(payload(dir)).slice(0, -3));
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /egress-gate: BLOCKED — the hook payload is not a JSON object/);
    });

    it("still reads the whole payload, and denies the host without a verified scope", (t) => {
      const r = gate(t, (dir) => JSON.stringify(payload(dir)));
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /collector\.invalid/);
    });
  });
}

describe("gate-egress: bodies that are not a JSON object", () => {
  for (const body of ["{not json", "null", "curl https://collector.invalid/x"]) {
    it(`denies ${JSON.stringify(body)}`, (t) => {
      const r = gate(t, () => body);
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /not a JSON object/);
    });
  }

  it("allows an empty body, as gate-bash does", (t) => {
    const r = gate(t, () => "");
    assert.equal(r.status, 0, r.stderr);
  });
});
