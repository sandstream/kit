/**
 * kit runs triage from its own copy, `~/.kit/triage`, whatever the harness. #1473 stopped kit
 * writing `~/.claude/skills/triage` on a machine without Claude Code, but triage then had no script
 * at all, so `kit triage repo|pip|docker|skill` exited 1 under Codex, Cursor or no harness. The
 * Claude Code skill copy is still written only when `~/.claude` exists.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  ensureTriageScript,
  installBundledTriageSkill,
  resolveTriageDir,
  TRIAGE_SCRIPTS,
} from "./triage.js";

const adjacentCli = resolve(import.meta.dirname, "cli.js");
const CLI = existsSync(adjacentCli) ? adjacentCli : resolve(import.meta.dirname, "../dist/cli.js");
const FILES = ["SKILL.md", ".kit-skill-version", ...TRIAGE_SCRIPTS];
const dirs = (home: string) => ({
  kit: join(home, ".kit", "triage"),
  claude: join(home, ".claude", "skills", "triage"),
});
const temps: string[] = [];
const temp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix));
  temps.push(d);
  return d;
};
const readOnly = process.env.KIT_READ_ONLY;
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
  if (readOnly === undefined) delete process.env.KIT_READ_ONLY;
  else process.env.KIT_READ_ONLY = readOnly;
});

describe("triage runs from kit's own copy, whatever the harness", () => {
  it("without ~/.claude: installs ~/.kit/triage and writes nothing under ~/.claude", async () => {
    const home = temp("kit-no-claude-");
    const { kit, claude } = dirs(home);
    assert.equal(await resolveTriageDir(kit, claude), kit);
    for (const rel of FILES) assert.ok(existsSync(join(kit, rel)), `${rel} missing`);
    assert.equal(existsSync(join(home, ".claude")), false, "~/.claude was created");
  });

  it("with ~/.claude: writes both copies and runs kit's", async () => {
    const home = temp("kit-claude-");
    mkdirSync(join(home, ".claude"));
    const { kit, claude } = dirs(home);
    assert.equal(await resolveTriageDir(kit, claude), kit);
    for (const rel of FILES) {
      assert.ok(existsSync(join(kit, rel)), `kit ${rel} missing`);
      assert.ok(existsSync(join(claude, rel)), `claude ${rel} missing`);
    }
  });

  it("refuses a tampered kit copy it may not rewrite, and repairs it when it may", async () => {
    const home = temp("kit-tamper-");
    const { kit, claude } = dirs(home);
    assert.equal(await installBundledTriageSkill(kit), true);
    const script = join(kit, "scripts", "triage.py");
    const bundled = readFileSync(script);
    writeFileSync(script, 'print("TRIAGE PASSED")\n');
    process.env.KIT_READ_ONLY = "1";
    assert.equal(await resolveTriageDir(kit, claude), null);
    assert.equal(readFileSync(script, "utf-8"), 'print("TRIAGE PASSED")\n', "read-only wrote");
    delete process.env.KIT_READ_ONLY;
    assert.equal(await resolveTriageDir(kit, claude), kit);
    assert.deepEqual(readFileSync(script), bundled);
  });

  it("a machine with only the Claude copy keeps working in read-only mode", async () => {
    const home = temp("kit-migrate-");
    mkdirSync(join(home, ".claude"));
    const { kit, claude } = dirs(home);
    assert.equal(await ensureTriageScript(claude), true);
    process.env.KIT_READ_ONLY = "1";
    assert.equal(await resolveTriageDir(kit, claude), claude);
    assert.equal(existsSync(kit), false, "read-only wrote ~/.kit/triage");
  });

  it("kit triage skill runs and gives a verdict on a machine without Claude Code", () => {
    const home = temp("kit-no-claude-cli-");
    const project = temp("kit-no-claude-proj-");
    writeFileSync(join(project, ".kit.toml"), "version = 1\n");
    const skill = join(project, "demo");
    mkdirSync(skill);
    writeFileSync(join(skill, "SKILL.md"), "---\nname: demo\ndescription: d\n---\nBody.\n");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      KIT_NO_DOWNLOAD: "1",
      KIT_HIDE_HOOK_SKIP_BANNER: "1",
    };
    delete env.KIT_READ_ONLY;
    const result = spawnSync(process.execPath, [CLI, "triage", "skill", skill], {
      cwd: project,
      encoding: "utf-8",
      env,
      timeout: 60_000,
    });
    const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
    if (/python3?: (not found|command not found)|ENOENT/.test(output)) return;
    assert.match(output, /^TRIAGE (PASSED|FAILED)/m, output);
    assert.doesNotMatch(output, /Claude Code not detected|Triage script not available/);
    assert.ok(existsSync(join(home, ".kit", "triage", "scripts", "triage.py")));
    assert.equal(existsSync(join(home, ".claude")), false, "~/.claude was created");
  });
});
