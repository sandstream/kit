/**
 * kit writes its triage skill into Claude Code's skills directory only when Claude Code made
 * `~/.claude`. `kit check` used to write 14 files under `~/.claude/skills/triage` on a machine with
 * no Claude Code at all; now that machine gets no write and a reported skip, never a pass.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { CLAUDE_CODE_NOT_DETECTED, ensureTriageScript, TRIAGE_SCRIPTS } from "./triage.js";

const adjacentCli = resolve(import.meta.dirname, "cli.js");
const CLI = existsSync(adjacentCli) ? adjacentCli : resolve(import.meta.dirname, "../dist/cli.js");

describe("triage skill install needs an existing ~/.claude", () => {
  it("writes nothing when the harness home is absent", async () => {
    const home = mkdtempSync(join(tmpdir(), "kit-no-claude-"));
    try {
      const target = join(home, ".claude", "skills", "triage");
      assert.equal(await ensureTriageScript(target), false);
      assert.equal(existsSync(join(home, ".claude")), false, "~/.claude was created");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("installs the skill as before when ~/.claude exists", async () => {
    const home = mkdtempSync(join(tmpdir(), "kit-claude-"));
    try {
      mkdirSync(join(home, ".claude"));
      const target = join(home, ".claude", "skills", "triage");
      assert.equal(await ensureTriageScript(target), true);
      for (const rel of ["SKILL.md", ".kit-skill-version", ...TRIAGE_SCRIPTS]) {
        assert.ok(existsSync(join(target, rel)), `${rel} missing`);
      }
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("kit triage reports the skip and does not pass on a machine without Claude Code", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-no-claude-cli-"));
    const project = mkdtempSync(join(tmpdir(), "kit-no-claude-proj-"));
    try {
      writeFileSync(join(project, ".kit.toml"), "version = 1\n");
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        KIT_NO_DOWNLOAD: "1",
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
      };
      delete env.KIT_READ_ONLY;
      const result = spawnSync(process.execPath, [CLI, "triage", "pip", "requests==2.32.3"], {
        cwd: project,
        encoding: "utf-8",
        env,
        timeout: 60_000,
      });
      const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
      assert.notEqual(result.status, 0, `triage passed: ${output}`);
      assert.ok(output.includes(CLAUDE_CODE_NOT_DETECTED), output);
      assert.equal(existsSync(join(home, ".claude")), false, "~/.claude was created");
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(project, { recursive: true, force: true });
    }
  });
});
