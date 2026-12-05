/**
 * The skill posture reads other harnesses' project skill folders (kit-research
 * unslop-anything-vs-kit: a skill under `.cursor/skills`, `.opencode/skills`, `.gemini/skills` or
 * `.github/skills` was absent from `kit agent-audit` with no word said; ub-mode-vs-kit found the
 * same for `.grok/skills`). A folder the harness table marks unread is still named by its row.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAgentSkillPosture } from "./agent-skill-posture.js";

function withRepo(test: (cwd: string, home: string) => void): void {
  const base = mkdtempSync(join(tmpdir(), "kit-skill-unread-"));
  try {
    mkdirSync(join(base, "repo"));
    mkdirSync(join(base, "home"));
    test(join(base, "repo"), join(base, "home"));
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

function skillIn(cwd: string, rel: string, name: string): void {
  const dir = join(cwd, ...rel.split("/"), name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "SKILL.md"), `---\nname: ${name}\ndescription: x\n---\nBody.\n`);
}

const unreadRow = (cwd: string, home: string) =>
  runAgentSkillPosture(cwd, home).find((r) => r.name === "skill posture: folders not read");

describe("skill posture: other harnesses' folders", () => {
  // decision-sweep-2026-12-04 Wave 2, item 2.2: the harness table marks these folders read, so the
  // posture lists their skills instead of naming the folders as unread.
  it("lists the skills in each other-harness folder, with the folder", () => {
    withRepo((cwd, home) => {
      skillIn(cwd, ".cursor/skills", "fixture-a");
      skillIn(cwd, ".cursor/skills", "fixture-b");
      skillIn(cwd, ".opencode/skills", "fixture-c");
      skillIn(cwd, ".gemini/skills", "fixture-d");
      mkdirSync(join(cwd, ".github", "skills"), { recursive: true });
      skillIn(cwd, ".grok/skills", "fixture-e");
      const rows = runAgentSkillPosture(cwd, home);
      assert.equal(unreadRow(cwd, home), undefined);
      for (const [skill, base] of [
        ["fixture-a", ".cursor/skills"],
        ["fixture-b", ".cursor/skills"],
        ["fixture-c", ".opencode/skills"],
        ["fixture-d", ".gemini/skills"],
        ["fixture-e", ".grok/skills"],
      ]) {
        const name = `skill ${skill} (project, ${base})`;
        assert.ok(
          rows.some((r) => r.name === name),
          `${name} in ${rows.map((r) => r.name).join("; ")}`,
        );
      }
    });
  });

  it("lists them next to Claude Code's skills, and never fails the audit", () => {
    withRepo((cwd, home) => {
      skillIn(cwd, ".claude/skills", "fixture-read");
      skillIn(cwd, ".github/skills", "fixture-copilot");
      const rows = runAgentSkillPosture(cwd, home);
      assert.ok(rows.some((r) => r.name.startsWith("skill fixture-read")));
      assert.ok(rows.some((r) => r.name === "skill fixture-copilot (project, .github/skills)"));
      assert.ok(rows.every((r) => r.status !== "fail"));
    });
  });

  it("adds no unread row when only read folders exist", () => {
    withRepo((cwd, home) => {
      skillIn(cwd, ".claude/skills", "fixture-read");
      assert.equal(unreadRow(cwd, home), undefined);
    });
  });
});
