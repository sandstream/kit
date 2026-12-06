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
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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

const gate = (payload: unknown) =>
  spawnSync(process.execPath, [CLI, "gate-bash"], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, KIT_NO_UPDATE_CHECK: "1", KIT_AUDIT_ANCHOR: "0" },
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
});
