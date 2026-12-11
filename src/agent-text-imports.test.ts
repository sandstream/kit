/**
 * `kit agent-text` follows `@path` imports for the harnesses that expand them (kit-research
 * `mitos-vs-kit`): a `CLAUDE.md` of `@AGENTS.md` made Claude Code read `AGENTS.md` too, and the
 * inventory counted 145 B for Claude Code where it loads 174 B.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { agentText } from "./agent-text.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function tree(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const base = mkdtempSync(join(tmpdir(), "kit-agent-text-imports-"));
  t.after(() => rmTemp(base));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(base, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return join(base, "project");
}

const AGENTS = "# Agents\n\nRun the tests first.\n";

describe("kit agent-text follows @path imports", () => {
  it("credits AGENTS.md to Claude Code through a CLAUDE.md of @AGENTS.md", (t) => {
    const root = tree(t, { "project/CLAUDE.md": "@AGENTS.md\n", "project/AGENTS.md": AGENTS });
    const report = agentText(root);
    const agents = report.files.find((f) => f.path === "AGENTS.md")!;
    assert.ok(agents.harnesses.includes("Claude Code"), agents.harnesses.join(", "));
    assert.ok(agents.harnesses.includes("Codex"));
    const claude = report.harnesses.find((h) => h.harness === "Claude Code")!;
    assert.deepEqual([claude.files, claude.bytes], [2, 11 + Buffer.byteLength(AGENTS)]);
    assert.equal(report.totals.files, 2, "an imported file is listed once");
  });

  it("lists an imported file that is no harness surface, for the importing harness only", (t) => {
    const root = tree(t, {
      "project/CLAUDE.md": "See @docs/conventions.md and @docs/conventions.md again.\n",
      "project/docs/conventions.md": "conventions\n",
    });
    const report = agentText(root);
    const doc = report.files.find((f) => f.path === "docs/conventions.md")!;
    assert.deepEqual([doc.kind, doc.harnesses], ["instructions", ["Claude Code"]]);
    const claude = report.harnesses.find((h) => h.harness === "Claude Code")!;
    assert.equal(claude.files, 2, "counted once although imported twice");
  });

  it("credits GEMINI.md imports to Gemini CLI, and leaves a no-import project as it was", (t) => {
    // A CLAUDE.md keeps Claude Code from reading AGENTS.md directly (agent-text-agents-md.test.ts).
    const root = tree(t, {
      "project/GEMINI.md": "@./AGENTS.md\n",
      "project/CLAUDE.md": "# Rules\n",
      "project/AGENTS.md": AGENTS,
    });
    const agents = agentText(root).files.find((f) => f.path === "AGENTS.md")!;
    assert.ok(agents.harnesses.includes("Gemini CLI"));
    assert.ok(!agents.harnesses.includes("Claude Code"));

    const plain = tree(t, { "project/CLAUDE.md": "# Rules\n", "project/AGENTS.md": AGENTS });
    const plainAgents = agentText(plain).files.find((f) => f.path === "AGENTS.md")!;
    assert.ok(!plainAgents.harnesses.includes("Claude Code"));
  });

  it("does not follow an import outside the project, nor one in a code span", (t) => {
    const root = tree(t, {
      "project/CLAUDE.md": "@../outside.md\nMention `@AGENTS.md` without importing it.\n",
      "project/AGENTS.md": AGENTS,
      "outside.md": "outside the project\n",
    });
    const report = agentText(root);
    assert.ok(!report.files.some((f) => f.path.includes("outside")));
    const agents = report.files.find((f) => f.path === "AGENTS.md")!;
    assert.ok(!agents.harnesses.includes("Claude Code"));
  });
});
