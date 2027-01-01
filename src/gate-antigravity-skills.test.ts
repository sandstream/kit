import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { antigravitySkillVisibility } from "./gate-antigravity-skills.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function writeSkill(dir: string, name: string): void {
  mkdirSync(join(dir, name), { recursive: true });
  writeFileSync(join(dir, name, "SKILL.md"), `---\nname: ${name}\n---\n`);
}

describe("antigravitySkillVisibility (issue #1532)", () => {
  it("returns undefined when Antigravity is not configured in project or home", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-agy-vis-none-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      mkdirSync(repo, { recursive: true });
      writeSkill(join(home, ".claude", "skills"), "design-system");
      const row = antigravitySkillVisibility(repo, { home, env: {} });
      assert.equal(row, undefined);
    } finally {
      rmTemp(dir);
    }
  });

  it("warns when Claude Code skills are invisible to Antigravity", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-agy-vis-warn-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      mkdirSync(join(repo, ".agents"), { recursive: true });
      writeSkill(join(home, ".claude", "skills"), "brand-design");
      writeSkill(join(repo, ".claude", "skills"), "local-helper");
      writeSkill(join(home, ".agents", "skills"), "shared-skill");
      writeSkill(join(home, ".claude", "skills"), "shared-skill");

      const row = antigravitySkillVisibility(repo, { home, env: {} });
      assert.ok(row);
      assert.equal(row.status, "warn");
      assert.match(row.detail, /brand-design/);
      assert.match(row.detail, /local-helper/);
      assert.doesNotMatch(row.detail, /shared-skill/);
      assert.match(row.suggestion ?? "", /\.agents\/skills/);
    } finally {
      rmTemp(dir);
    }
  });

  it("passes when every Claude Code skill is also visible to Antigravity via folder or symlink", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-agy-vis-ok-"));
    try {
      const home = join(dir, "home");
      const repo = join(dir, "repo");
      mkdirSync(join(repo, ".agents", "skills"), { recursive: true });
      mkdirSync(join(home, ".agents", "skills"), { recursive: true });
      writeSkill(join(home, ".claude", "skills"), "brand-design");
      writeSkill(join(home, ".gemini", "config", "skills"), "brand-design");
      writeSkill(join(repo, ".claude", "skills"), "repo-skill");
      if (process.platform === "win32") {
        writeSkill(join(repo, ".agents", "skills"), "repo-skill");
      } else {
        symlinkSync(
          join(repo, ".claude", "skills", "repo-skill"),
          join(repo, ".agents", "skills", "repo-skill"),
        );
      }

      const row = antigravitySkillVisibility(repo, { home, env: {} });
      assert.ok(row);
      assert.equal(row.status, "pass");
    } finally {
      rmTemp(dir);
    }
  });
});
