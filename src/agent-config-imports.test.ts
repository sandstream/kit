/**
 * `kit agent-config` on a `CLAUDE.md` that imports `AGENTS.md` (kit-research `mitos-vs-kit`): the
 * block went into both files (11 → 1,180 B and 29 → 1,198 B), so Claude Code, which expands the
 * import, loaded it twice. It now goes into the imported file only, and `agent block liveness`
 * judges Claude Code by that file.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { KIT_BLOCK_BEGIN, blockCarriers, writeAgentConfig } from "./agent-config.js";
import { checkAgentBlock } from "./check-agent-block.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function tree(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const base = mkdtempSync(join(tmpdir(), "kit-agent-config-imports-"));
  t.after(() => rmTemp(base));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(base, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return join(base, "p");
}

const blocks = (root: string, file: string): number =>
  readFileSync(join(root, file), "utf8").split(KIT_BLOCK_BEGIN).length - 1;

const AGENTS = "# Agents\n\nRun the tests first.\n";
const TARGETS = [
  { agent: "Claude Code", file: "CLAUDE.md" },
  { agent: "Codex", file: "AGENTS.md" },
];

describe("kit agent-config writes its block once through an @import", () => {
  it("leaves a CLAUDE.md of @AGENTS.md as is and writes AGENTS.md", async (t) => {
    const root = tree(t, { "p/CLAUDE.md": "@AGENTS.md\n", "p/AGENTS.md": AGENTS });
    const results = await writeAgentConfig(root, TARGETS, { userRules: null });
    assert.equal(readFileSync(join(root, "CLAUDE.md"), "utf8"), "@AGENTS.md\n");
    assert.equal(blocks(root, "AGENTS.md"), 1);
    const claude = results.find((r) => r.agent === "Claude Code")!;
    assert.equal(claude.action, "unchanged");
    assert.match(claude.detail, /CLAUDE\.md imports AGENTS\.md/);

    const row = await checkAgentBlock(root, null);
    assert.equal(row.status, "pass", row.detail);
    assert.match(row.detail, /AGENTS\.md \(Claude Code, through CLAUDE\.md\)/);
  });

  it("warns for Claude Code when the block in the imported file goes stale", async (t) => {
    const root = tree(t, { "p/CLAUDE.md": "@AGENTS.md\n", "p/AGENTS.md": AGENTS });
    await writeAgentConfig(root, TARGETS, { userRules: null });
    const text = readFileSync(join(root, "AGENTS.md"), "utf8");
    writeFileSync(join(root, "AGENTS.md"), text.replace("kit check", "kit chek"));
    const stale = await checkAgentBlock(root, null);
    assert.equal(stale.status, "warn", stale.detail);
    assert.match(stale.detail, /stale in AGENTS\.md \(Claude Code, through CLAUDE\.md\)/);
  });

  it("writes both files when nothing is imported, or when AGENTS.md imports CLAUDE.md", async (t) => {
    const plain = tree(t, { "p/CLAUDE.md": "# Rules\n", "p/AGENTS.md": AGENTS });
    await writeAgentConfig(plain, TARGETS, { userRules: null });
    assert.deepEqual([blocks(plain, "CLAUDE.md"), blocks(plain, "AGENTS.md")], [1, 1]);

    // Codex reads AGENTS.md as text and expands no import, so it needs its own copy.
    const reverse = tree(t, { "p/CLAUDE.md": "# Rules\n", "p/AGENTS.md": "@CLAUDE.md\n" });
    await writeAgentConfig(reverse, TARGETS, { userRules: null });
    assert.deepEqual([blocks(reverse, "CLAUDE.md"), blocks(reverse, "AGENTS.md")], [1, 1]);
  });

  it("does not follow an import outside the project, or one in a code span", async (t) => {
    const root = tree(t, {
      "p/CLAUDE.md": "@../AGENTS.md\nSee `@AGENTS.md`.\n",
      "p/AGENTS.md": AGENTS,
      "AGENTS.md": AGENTS,
    });
    assert.deepEqual(
      blockCarriers(root, TARGETS).map((c) => c.via),
      [undefined, undefined],
    );
    await writeAgentConfig(root, TARGETS, { userRules: null });
    assert.deepEqual([blocks(root, "CLAUDE.md"), blocks(root, "AGENTS.md")], [1, 1]);
    assert.equal(readFileSync(join(dirname(root), "AGENTS.md"), "utf8"), AGENTS);
  });

  it("keeps the block in both when two followers import each other; Gemini CLI follows too", (t) => {
    const loop = tree(t, { "p/CLAUDE.md": "@GEMINI.md\n", "p/GEMINI.md": "@CLAUDE.md\n" });
    const pair = [
      { agent: "Claude Code", file: "CLAUDE.md" },
      { agent: "Gemini CLI", file: "GEMINI.md" },
    ];
    assert.deepEqual(
      blockCarriers(loop, pair).map((c) => c.via),
      [undefined, undefined],
    );
    const gemini = tree(t, { "p/GEMINI.md": "@./AGENTS.md\n", "p/AGENTS.md": AGENTS });
    const carriers = blockCarriers(gemini, [
      { agent: "Gemini CLI", file: "GEMINI.md" },
      { agent: "Codex", file: "AGENTS.md" },
    ]);
    assert.deepEqual(
      carriers.map((c) => c.via),
      ["AGENTS.md", undefined],
    );
  });
});
