/**
 * ADR-0012's "What kit does not enforce" list, held against the gate (kit-research `pogon-vs-kit`).
 *
 * A merge through an MCP tool passed `gate-bash` while the list named only shell forms for class 3,
 * so the ADR declared less than it should. Each row here is a call the list says passes: it must
 * still pass, and the list must still name it. When kit starts refusing one, this test fails until
 * the line moves to "What kit enforces today".
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DIST = dirname(fileURLToPath(import.meta.url));
const CLI = join(DIST, "cli.js");
const ADR = join(DIST, "..", "docs", "adr", "0012-leaving-the-box-is-a-gated-action.md");

/** The section of the ADR between "What kit does not enforce" and the next heading. */
function unenforced(): string {
  const text = readFileSync(ADR, "utf8");
  const start = text.indexOf("## What kit does not enforce");
  assert.ok(start >= 0, "ADR-0012 has a 'What kit does not enforce' section");
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start, end < 0 ? undefined : end);
}

const gate = (payload: unknown, name = "gate-bash", cwd?: string) =>
  spawnSync(process.execPath, [CLI, name], {
    cwd,
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: {
      ...process.env,
      KIT_NO_UPDATE_CHECK: "1",
      KIT_AUDIT_ANCHOR: "0",
      ...(cwd ? { HOME: join(cwd, ".home"), USERPROFILE: join(cwd, ".home") } : {}),
    },
    timeout: 60_000,
  });

const MERGE = { owner: "o", repo: "r", pullNumber: 1, merge_method: "squash" };

describe("ADR-0012: what kit does not enforce", () => {
  it("names class 3 through an MCP tool, which gate-bash passes (Claude Code and Codex)", () => {
    const tool = "mcp__github__merge_pull_request";
    const claude = { session_id: "s", hook_event_name: "PreToolUse", tool_name: tool };
    const codex = { ...claude, turn_id: "turn-1", model: "gpt-5", tool_use_id: "call-1" };
    for (const payload of [claude, codex]) {
      const run = gate({ ...payload, tool_input: MERGE });
      assert.equal(run.status, 0, `${tool} is refused now: move it to "enforced". ${run.stderr}`);
    }
    assert.match(
      unenforced(),
      /\*\*Class 3, through an MCP tool:\*\*[^]*mcp__github__merge_pull_request/,
    );
  });

  it("names the cloud keys, cloud grants, admin writes, rooms and custom lanes that pass", () => {
    const open: Array<[string, RegExp]> = [
      ["aws iam create-access-key --user-name ci", /long-lived cloud keys[^]*create-access-key/],
      [
        "gcloud projects add-iam-policy-binding p --member user:a@other.example --role roles/owner",
        /administrator grants[^]*add-iam-policy-binding/,
      ],
      ["az role assignment create --assignee x --role Owner", /administrator grants[^]*az role/],
      [
        "curl -X DELETE https://api.stripe.com/v1/customers/c1",
        /administrative web service[^]*api\.stripe\.com/,
      ],
      ["coffeehouse share", /agent-to-agent room[^]*coffeehouse share/],
      ["fastlane ios release", /mobile store submission[^]*fastlane ios release/],
    ];
    for (const [command, named] of open) {
      const run = gate({ tool_name: "Bash", tool_input: { command } });
      assert.equal(
        run.status,
        0,
        `${command} is refused now: move it to "enforced". ${run.stderr}`,
      );
      assert.match(unenforced(), named, command);
    }
  });

  it("names egress from a long-running local process: only its start is seen (Claude Code and Codex)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-adr-0012-daemon-"));
    t.after(() => rmTemp(dir));
    const claude = { session_id: "s", cwd: dir, hook_event_name: "PreToolUse", tool_name: "Bash" };
    const codex = { ...claude, turn_id: "turn-1", model: "gpt-5", tool_use_id: "call-1" };
    const start = "some-daemon mount https://mcp.example.invalid/mcp /tmp/mcp";
    // Each call makes the running daemon send a request; the call itself names no host.
    const later = ["/tmp/mcp/tools/do_stuff --query x", "cat /tmp/mcp/resources/foo/a/b/c"];
    for (const payload of [claude, codex]) {
      const run = (command: string, name: string) =>
        gate({ ...payload, tool_input: { command } }, name, dir);
      const started = run(start, "gate-egress");
      assert.equal(started.status, 2, `the start command names the host: ${started.stderr}`);
      for (const command of later) {
        for (const name of ["gate-egress", "gate-bash"]) {
          const r = run(command, name);
          assert.equal(
            r.status,
            0,
            `${name} refuses ${command} now: move it to "enforced". ${r.stderr}`,
          );
        }
      }
    }
    assert.match(
      unenforced(),
      /\*\*Class 1, from a long-running local process:\*\*[^]*do_stuff[^]*resources/,
    );
  });
});
