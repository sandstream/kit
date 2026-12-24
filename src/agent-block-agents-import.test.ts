import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { KIT_BLOCK_BEGIN, upsertKitBlock, writeAgentConfig } from "./agent-config.js";
import { checkAgentBlock } from "./check-agent-block.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const RULES = "# Shop\n\nNever call the live payment API from tests.\n";

function project(t: TestContext, files: Record<string, string>): (file: string) => string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agents-import-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, ".claude"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return (file) => join(dir, file);
}

const read = (path: string) => readFileSync(path, "utf8");

describe("a CLAUDE.md that kit creates", () => {
  it("imports the project's AGENTS.md instead of hiding it from Claude Code", async (t) => {
    const at = project(t, { "AGENTS.md": RULES });
    const results = await writeAgentConfig(at("."));
    assert.equal(read(at("CLAUDE.md")), "@AGENTS.md\n");
    assert.equal(results.find((r) => r.file === "CLAUDE.md")?.action, "created");
    assert.ok(read(at("AGENTS.md")).startsWith(RULES));
    assert.ok(read(at("AGENTS.md")).includes(KIT_BLOCK_BEGIN));
    assert.equal((await checkAgentBlock(at("."), null)).status, "pass");
    assert.ok((await writeAgentConfig(at("."))).every((r) => r.action === "unchanged"));
  });

  it("is repaired when an earlier kit wrote only its own block there", async (t) => {
    const at = project(t, {
      "AGENTS.md": upsertKitBlock(RULES).next,
      "CLAUDE.md": upsertKitBlock("").next,
    });
    assert.equal((await checkAgentBlock(at("."), null)).status, "warn");
    await writeAgentConfig(at("."));
    assert.equal(read(at("CLAUDE.md")), "@AGENTS.md\n");
    assert.equal((await checkAgentBlock(at("."), null)).status, "pass");
  });

  it("stays the person's when it holds a line of their own", async (t) => {
    const at = project(t, { "AGENTS.md": RULES, "CLAUDE.md": "# Claude\n\nUse the shop skill.\n" });
    await writeAgentConfig(at("."));
    assert.ok(read(at("CLAUDE.md")).startsWith("# Claude\n\nUse the shop skill.\n"));
    assert.ok(!read(at("CLAUDE.md")).includes("@AGENTS.md"));
  });

  it("carries the block itself when AGENTS.md has no rules of the project's", async (t) => {
    const at = project(t, { "AGENTS.md": "" });
    await writeAgentConfig(at("."));
    assert.ok(read(at("CLAUDE.md")).includes(KIT_BLOCK_BEGIN));
  });

  for (const file of [".claude/CLAUDE.md", "CLAUDE.local.md"]) {
    it(`changes nothing about AGENTS.md when ${file} already keeps it from loading`, async (t) => {
      const at = project(t, { "AGENTS.md": RULES, [file]: "Mine.\n" });
      await writeAgentConfig(at("."));
      assert.ok(read(at("CLAUDE.md")).includes(KIT_BLOCK_BEGIN));
      assert.ok(!read(at("CLAUDE.md")).includes("@AGENTS.md"));
    });
  }

  it("is not written in read-only mode", async (t) => {
    const at = project(t, { "AGENTS.md": RULES });
    const prev = process.env.KIT_READ_ONLY;
    process.env.KIT_READ_ONLY = "1";
    t.after(() => {
      if (prev === undefined) delete process.env.KIT_READ_ONLY;
      else process.env.KIT_READ_ONLY = prev;
    });
    await writeAgentConfig(at("."));
    assert.equal(existsSync(at("CLAUDE.md")), false);
  });
});
