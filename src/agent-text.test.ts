/**
 * `kit agent-text` (kit-research `prose-ablation-prompt-vs-kit-rig`, decision sweep 2.6): every
 * agent-facing file per harness, with bytes and the bytes repeated across files.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { agentText } from "./agent-text.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function project(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-text-"));
  t.after(() => rmTemp(dir));
  return dir;
}

function put(root: string, rel: string, text: string): void {
  const path = join(root, ...rel.split("/"));
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

const BLOCK = [
  "## kit",
  "- Start: `kit check`, then fix what fails before anything else.",
  "- Secrets: `kit secrets`; placeholders go in `.env.example` only.",
  "",
].join("\n");

/** One file per surface, and two that are not agent text (`node_modules`, `README.md`). */
const EVERY_SURFACE: Record<string, string> = {
  "CLAUDE.md": "# Project\n",
  "AGENTS.md": "# Agents\n",
  "AGENTS.override.md": "override\n",
  "GEMINI.md": "gemini\n",
  ".cursorrules": "cursor\n",
  ".cursor/rules/style.mdc": "---\nalwaysApply: true\n---\nstyle\n",
  ".github/copilot-instructions.md": "copilot\n",
  ".github/instructions/ts.instructions.md": "ts\n",
  ".github/prompts/release.prompt.md": "release\n",
  ".claude/rules/testing.md": "testing\n",
  ".claude/commands/ship.md": "ship\n",
  ".claude/agents/reviewer.md": "reviewer\n",
  ".claude/skills/triage/SKILL.md": "skill\n",
  ".claude/skills/triage/reference.md": "loaded on demand, not counted\n",
  ".agents/skills/lint/SKILL.md": "codex skill\n",
  ".clinerules/style.md": "cline\n",
  ".clinerules/hooks/PreToolUse": "#!/bin/sh\n",
  ".windsurf/rules/a.md": "windsurf\n",
  ".roo/rules/a.md": "roo\n",
  ".kiro/steering/product.md": "kiro\n",
  ".augment-guidelines": "augment\n",
  ".gemini/commands/review.toml": 'prompt = "review"\n',
  ".opencode/agent/docs.md": "opencode agent\n",
  "packages/web/CLAUDE.md": "nested\n",
  "node_modules/x/CLAUDE.md": "never read\n",
  "README.md": "not agent text\n",
};

describe("agentText: files and harnesses", () => {
  it("lists each harness's files, with bytes and who reads them", (t) => {
    const root = project(t);
    for (const [rel, text] of Object.entries(EVERY_SURFACE)) put(root, rel, text);
    const report = agentText(root);
    const byPath = new Map(report.files.map((f) => [f.path, f]));
    assert.deepEqual(
      [...byPath.keys()],
      [
        ".agents/skills/lint/SKILL.md",
        ".augment-guidelines",
        ".claude/agents/reviewer.md",
        ".claude/commands/ship.md",
        ".claude/rules/testing.md",
        ".claude/skills/triage/SKILL.md",
        ".clinerules/style.md",
        ".cursor/rules/style.mdc",
        ".cursorrules",
        ".gemini/commands/review.toml",
        ".github/copilot-instructions.md",
        ".github/instructions/ts.instructions.md",
        ".github/prompts/release.prompt.md",
        ".kiro/steering/product.md",
        ".opencode/agent/docs.md",
        ".roo/rules/a.md",
        ".windsurf/rules/a.md",
        "AGENTS.md",
        "AGENTS.override.md",
        "CLAUDE.md",
        "GEMINI.md",
        "packages/web/CLAUDE.md",
      ],
    );
    assert.equal(byPath.get("CLAUDE.md")?.bytes, 10);
    assert.deepEqual(byPath.get("CLAUDE.md")?.harnesses, ["Claude Code"]);
    assert.ok(byPath.get("AGENTS.md")?.harnesses.includes("Codex"));
    assert.ok(byPath.get("AGENTS.md")?.harnesses.includes("OpenCode"));
    assert.equal(byPath.get(".claude/skills/triage/SKILL.md")?.kind, "skill");
    assert.deepEqual(byPath.get(".agents/skills/lint/SKILL.md")?.harnesses, ["Codex"]);
    assert.deepEqual(byPath.get(".cursor/rules/style.mdc")?.harnesses, ["Cursor"]);
    assert.equal(byPath.get(".github/prompts/release.prompt.md")?.kind, "prompt");
    assert.equal(
      report.totals.bytes,
      report.files.reduce((sum, f) => sum + f.bytes, 0),
    );
    const claude = report.harnesses.find((h) => h.harness === "Claude Code");
    assert.equal(claude?.files, 6);
  });
});

describe("agentText: duplicated bytes", () => {
  it("counts kit's block copied into three files as repeated, per file and per harness", (t) => {
    const root = project(t);
    put(root, "CLAUDE.md", `# Claude\n\n${BLOCK}`);
    put(root, "AGENTS.md", `# Agents\n\n${BLOCK}`);
    put(root, ".cursorrules", BLOCK);
    const report = agentText(root);
    const shared = Buffer.byteLength(BLOCK.split("\n").slice(1, 3).join("\n") + "\n");
    for (const f of report.files) assert.equal(f.sharedBytes, shared, f.path);
    assert.equal(report.totals.repeatedBytes, shared * 2);
    const byPath = new Map(report.files.map((f) => [f.path, f]));
    assert.deepEqual(byPath.get("CLAUDE.md")?.sharesWith, [
      { path: ".cursorrules", bytes: shared },
      { path: "AGENTS.md", bytes: shared },
    ]);
    // Cursor reads AGENTS.md and .cursorrules, so it loads the block twice; Claude Code once.
    const harness = new Map(report.harnesses.map((h) => [h.harness, h]));
    assert.equal(harness.get("Cursor")?.repeatedBytes, shared);
    assert.equal(harness.get("Claude Code")?.repeatedBytes, 0);
    // Short lines ("## kit") never count as shared.
    assert.equal(report.minSharedLineBytes, 20);
    assert.deepEqual(report.identical, []);
  });

  it("groups identical files, and reads a symlinked one as its target", (t) => {
    const root = project(t);
    put(root, "CLAUDE.md", "# Same rules in two files, kept identical by a test\n");
    put(root, "AGENTS.md", "# Same rules in two files, kept identical by a test\n");
    try {
      symlinkSync("CLAUDE.md", join(root, "GEMINI.md"));
    } catch {
      // Windows without symlink rights: the identical-file part still holds.
    }
    const report = agentText(root);
    const gemini = report.files.find((f) => f.path === "GEMINI.md");
    const group = report.identical[0] ?? [];
    assert.ok(group.includes("AGENTS.md") && group.includes("CLAUDE.md"), String(group));
    if (gemini) {
      assert.equal(gemini.symlink, true);
      assert.ok(group.includes("GEMINI.md"));
    }
  });
});

describe("agentText: Aider and coverage", () => {
  it("reads CONVENTIONS.md only when Aider's config names it", (t) => {
    const root = project(t);
    put(root, "CONVENTIONS.md", "Use tabs.\n");
    assert.equal(agentText(root).files.length, 0);
    put(root, ".aider.conf.yml", "read:\n  - CONVENTIONS.md\n");
    const files = agentText(root).files;
    assert.deepEqual(
      files.map((f) => [f.path, f.harnesses]),
      [["CONVENTIONS.md", ["Aider"]]],
    );
  });

  it("names the harnesses it covers, Codex included", (t) => {
    const covered = agentText(project(t)).coveredHarnesses;
    for (const h of ["Claude Code", "Codex", "Cursor", "Cline", "GitHub Copilot", "Gemini CLI"])
      assert.ok(covered.includes(h), h);
    assert.ok(covered.includes("Aider"));
  });
});
