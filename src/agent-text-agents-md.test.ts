/**
 * Claude Code (v2.1.277+) reads `AGENTS.md` directly when no `CLAUDE.md`, `.claude/CLAUDE.md` or
 * `CLAUDE.local.md` is in that directory or above it (code.claude.com/docs/en/memory, "When Claude
 * Code reads AGENTS.md"). `kit agent-text` credited `AGENTS.md` to Claude Code only through an
 * `@AGENTS.md` import, so a repository set up for other agents showed Claude Code reading nothing.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { agentText } from "./agent-text.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function tree(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-agent-text-agents-md-"));
  t.after(() => rmTemp(root));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(root, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return root;
}

const AGENTS = "# Agents\n\nRun the tests first.\n";
const claudeReads = (root: string, path: string) =>
  agentText(root)
    .files.find((f) => f.path === path)!
    .harnesses.includes("Claude Code");

describe("kit agent-text: Claude Code reads AGENTS.md when there is no CLAUDE.md", () => {
  it("credits a root AGENTS.md, with its bytes, and follows its imports", (t) => {
    const root = tree(t, { "AGENTS.md": `${AGENTS}@docs/style.md\n`, "docs/style.md": "style\n" });
    const report = agentText(root);
    assert.ok(claudeReads(root, "AGENTS.md"));
    const claude = report.harnesses.find((h) => h.harness === "Claude Code")!;
    assert.deepEqual(claude.files, 2, "AGENTS.md and the file it imports");
  });

  it("does not credit it when a CLAUDE.md, .claude/CLAUDE.md or CLAUDE.local.md is in effect", (t) => {
    for (const file of ["CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md"]) {
      const root = tree(t, { [file]: "# Rules\n", "AGENTS.md": AGENTS });
      assert.ok(!claudeReads(root, "AGENTS.md"), file);
    }
  });

  it("decides a subdirectory AGENTS.md by its own folder and the folders above it", (t) => {
    const root = tree(t, {
      "AGENTS.md": AGENTS,
      "pkg/a/AGENTS.md": AGENTS,
      "pkg/b/CLAUDE.md": "# b\n",
      "pkg/b/AGENTS.md": AGENTS,
    });
    assert.ok(claudeReads(root, "pkg/a/AGENTS.md"));
    assert.ok(!claudeReads(root, "pkg/b/AGENTS.md"));
    const above = tree(t, { "CLAUDE.md": "# root\n", "pkg/a/AGENTS.md": AGENTS });
    assert.ok(!claudeReads(above, "pkg/a/AGENTS.md"));
  });
});
