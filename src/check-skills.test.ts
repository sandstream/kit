import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkSkills } from "./check-skills.js";

// Override the skills base path by patching the module's SKILLS_BASE constant
// Since it's not injectable, we test observable behavior via temp directories
// and the real filesystem behavior for missing skills

describe("checkSkills", () => {
  it("returns empty array when no skills configured", async () => {
    const results = await checkSkills({ required: {}, optional: {} });
    assert.deepEqual(results, []);
  });

  it("marks required skills correctly", async () => {
    const results = await checkSkills({
      required: { "nonexistent-skill-xyz": "1.0.0" },
    });

    assert.equal(results.length, 1);
    assert.equal(results[0].name, "nonexistent-skill-xyz");
    assert.equal(results[0].required, true);
    assert.equal(results[0].versionSpec, "1.0.0");
  });

  it("marks optional skills correctly", async () => {
    const results = await checkSkills({
      optional: { "nonexistent-optional-skill": "^2.0" },
    });

    assert.equal(results.length, 1);
    assert.equal(results[0].name, "nonexistent-optional-skill");
    assert.equal(results[0].required, false);
    assert.equal(results[0].versionSpec, "^2.0");
  });

  it("reports not installed for skills that do not exist", async () => {
    const results = await checkSkills({
      required: { "skill-that-does-not-exist-xyz": "1.0.0" },
    });

    assert.equal(results[0].installed, false);
  });

  it("checks both required and optional skills", async () => {
    const results = await checkSkills({
      required: { "req-skill-xyz": "1.0.0" },
      optional: { "opt-skill-xyz": "2.0.0" },
    });

    assert.equal(results.length, 2);
    const req = results.find((r) => r.name === "req-skill-xyz")!;
    const opt = results.find((r) => r.name === "opt-skill-xyz")!;

    assert.equal(req.required, true);
    assert.equal(opt.required, false);
    assert.equal(req.installed, false);
    assert.equal(opt.installed, false);
  });

  it("handles undefined required and optional gracefully", async () => {
    const results = await checkSkills({});
    assert.deepEqual(results, []);
  });

  it("discovers skills installed in ~/.claude/skills and ~/.agents/skills", async () => {
    const { mkdirSync, mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { rmTemp } = await import("./temp-cleanup.test-support.js");
    const home = mkdtempSync(join(tmpdir(), "kit-check-skills-"));
    try {
      mkdirSync(join(home, ".claude", "skills", "claude-only"), { recursive: true });
      writeFileSync(join(home, ".claude", "skills", "claude-only", "SKILL.md"), "# s\n");
      mkdirSync(join(home, ".agents", "skills", "agy-only"), { recursive: true });
      writeFileSync(join(home, ".agents", "skills", "agy-only", "SKILL.md"), "# s\n");
      const results = await checkSkills(
        { required: { "claude-only": "*", "agy-only": "*", missing: "*" } },
        { home, env: {} },
      );
      assert.equal(results.find((r) => r.name === "claude-only")?.installed, true);
      assert.equal(results.find((r) => r.name === "agy-only")?.installed, true);
      assert.equal(results.find((r) => r.name === "missing")?.installed, false);
    } finally {
      rmTemp(home);
    }
  });
});
