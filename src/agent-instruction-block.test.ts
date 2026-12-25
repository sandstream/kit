import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { KIT_INSTRUCTION, writeAgentConfig } from "./agent-config.js";
import { checkAgentBlock } from "./check-agent-block.js";
import { gateAwareInstruction, hasClaudeEnvWriteGate } from "./agent-instruction-block.js";

describe("gate-aware KIT_INSTRUCTION rendering", () => {
  it("drops the redundant .env* prose on CLAUDE.md when gate-env is wired, and keeps it elsewhere", () => {
    const gated = gateAwareInstruction(KIT_INSTRUCTION, "CLAUDE.md", { envGateWired: true });
    assert.ok(!gated.includes("never write a secret value into `.env*` yourself"));
    assert.ok(gated.includes("placeholders go in `.env.example`."));

    const ungated = gateAwareInstruction(KIT_INSTRUCTION, "CLAUDE.md", { envGateWired: false });
    assert.equal(ungated, KIT_INSTRUCTION);

    const agentsMd = gateAwareInstruction(KIT_INSTRUCTION, "AGENTS.md", { envGateWired: true });
    assert.equal(agentsMd, KIT_INSTRUCTION);
  });

  it("detects gate-env in .claude/settings.json and stays in sync between writeAgentConfig and checkAgentBlock", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-gate-prose-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, ".claude"), { recursive: true });
    writeFileSync(
      join(dir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            { matcher: "Write|Edit", hooks: [{ type: "command", command: "kit gate-env" }] },
          ],
        },
      }),
    );
    assert.equal(hasClaudeEnvWriteGate(dir), true);

    await writeAgentConfig(dir, [
      { agent: "Claude Code", file: "CLAUDE.md" },
      { agent: "Codex", file: "AGENTS.md" },
    ]);
    const claude = readFileSync(join(dir, "CLAUDE.md"), "utf8");
    const agents = readFileSync(join(dir, "AGENTS.md"), "utf8");
    assert.ok(!claude.includes("never write a secret value into `.env*` yourself"));
    assert.ok(agents.includes("never write a secret value into `.env*` yourself"));

    const check = await checkAgentBlock(dir, null);
    assert.equal(check.status, "pass", check.detail);
  });
});
