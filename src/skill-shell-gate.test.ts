/**
 * `kit agent-config` wires `gate-bash` on Claude Code's PreSkillShellCommand event too, so a
 * skill's injected shell commands (which skip PreToolUse) are gated, and skips it only for a
 * Claude Code known to predate the event (kit-research mcp-shipped-skills-vs-kit).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, it } from "node:test";
import { installInstallGate } from "./agent-config.js";
import { gateSettingsWriteRefusal } from "./gate-self-edit.js";
import {
  missingSkillShellGateDetail,
  parseClaudeCodeVersion,
  predatesSkillShellEvent,
} from "./skill-shell-gate.js";

const savedPath = process.env.PATH;
let root = "";
let project = "";

/** A `claude` first on PATH that prints `version`, or, for null, one that fails (version unknown). */
function fakeClaude(version: string | null): void {
  const bin = join(root, `bin-${version ?? "none"}`);
  mkdirSync(bin, { recursive: true });
  const sh = version === null ? "exit 1" : `echo "${version} (Claude Code)"`;
  const cmd = version === null ? "@exit /b 1" : `@echo ${version} (Claude Code)`;
  // Windows: kit starts `claude` through cmd.exe, which finds the .cmd shim through PATHEXT.
  if (process.platform === "win32") writeFileSync(join(bin, "claude.cmd"), `${cmd}\r\n`);
  else writeFileSync(join(bin, "claude"), `#!/bin/sh\n${sh}\n`, { mode: 0o755 });
  process.env.PATH = `${bin}${delimiter}${savedPath ?? ""}`;
}

type Settings = { hooks: Record<string, { matcher?: string; hooks: Record<string, unknown>[] }[]> };
const settings = (): Settings =>
  JSON.parse(readFileSync(join(project, ".claude", "settings.json"), "utf-8")) as Settings;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "kit-skill-shell-"));
  project = join(root, "proj");
  mkdirSync(join(project, ".claude"), { recursive: true });
});

afterEach(() => {
  process.env.PATH = savedPath;
  rmSync(root, { recursive: true, force: true });
});

describe("gate-bash on PreSkillShellCommand", () => {
  it("is written with matcher Bash|PowerShell and fails closed, like the PreToolUse gate", async () => {
    fakeClaude("2.1.332");
    await installInstallGate(project);
    const s = settings();
    const pre = s.hooks.PreToolUse.find((g) => g.matcher === "Bash|PowerShell");
    assert.ok(pre, "PreToolUse gate-bash group");
    assert.deepEqual(s.hooks.PreSkillShellCommand, [
      { matcher: "Bash|PowerShell", hooks: [pre.hooks[0]] },
    ]);
    assert.equal(pre.hooks[0].onFailure, "block");
  });

  it("is written when the Claude Code version cannot be read", async () => {
    fakeClaude(null);
    await installInstallGate(project);
    assert.equal(settings().hooks.PreSkillShellCommand.length, 1);
  });

  it("is skipped with a note for a Claude Code known to predate the event", async () => {
    fakeClaude("2.1.331");
    const r = await installInstallGate(project);
    assert.equal(settings().hooks.PreSkillShellCommand, undefined);
    assert.match(r.detail ?? "", /Claude Code 2\.1\.331 predates PreSkillShellCommand/);
  });

  it("is added to an install that already wires PreToolUse, once", async () => {
    fakeClaude("2.1.331");
    await installInstallGate(project);
    fakeClaude("2.1.334");
    const r = await installInstallGate(project);
    assert.equal(r.action, "updated");
    assert.match(r.detail ?? "", /skill's injected shell commands/);
    assert.equal((await installInstallGate(project)).action, "unchanged");
    assert.equal(settings().hooks.PreSkillShellCommand.length, 1);
  });
});

describe("gate-bash on PreSkillShellCommand: versions, liveness, self-edit", () => {
  it("reads versions and compares them with 2.1.332", () => {
    assert.deepEqual(parseClaudeCodeVersion("2.1.334 (Claude Code)\n"), [2, 1, 334]);
    assert.equal(parseClaudeCodeVersion("claude: not found"), null);
    assert.equal(predatesSkillShellEvent([2, 1, 331]), true);
    assert.equal(predatesSkillShellEvent([1, 9, 999]), true);
    assert.equal(predatesSkillShellEvent([2, 1, 332]), false);
    assert.equal(predatesSkillShellEvent([3, 0, 0]), false);
    assert.equal(predatesSkillShellEvent(null), false);
  });

  it("liveness names a gate-bash missing from the event, except on an older Claude Code", async () => {
    fakeClaude("2.1.331");
    await installInstallGate(project);
    const home = join(root, "home");
    const detail = missingSkillShellGateDetail(project, true, home, () => [2, 1, 334]);
    assert.match(detail ?? "", /not wired on PreSkillShellCommand/);
    assert.equal(
      missingSkillShellGateDetail(project, true, home, () => [2, 1, 331]),
      null,
    );
    assert.equal(missingSkillShellGateDetail(project, true, home, () => null) !== null, true);
    assert.equal(
      missingSkillShellGateDetail(project, false, home, () => null),
      null,
    );
    fakeClaude("2.1.334");
    await installInstallGate(project);
    assert.equal(
      missingSkillShellGateDetail(project, true, home, () => null),
      null,
    );
  });

  it("an agent's edit that drops the event's gate is refused", async () => {
    fakeClaude("2.1.334");
    await installInstallGate(project);
    const file = join(project, ".claude", "settings.json");
    const next = settings();
    delete (next.hooks as Record<string, unknown>).PreSkillShellCommand;
    const payload = {
      tool_name: "Write",
      tool_input: { file_path: file, content: JSON.stringify(next, null, 2) },
    };
    const refusal = gateSettingsWriteRefusal(payload, project, join(root, "home"));
    assert.match(refusal ?? "", /remove or change kit's gate hooks/);
  });
});

describe("kit gate-bash reads the PreSkillShellCommand payload", () => {
  const cli = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");
  /** The event's documented input: tool_name, tool_input.command, command_name, ... */
  const gate = (command: string) =>
    spawnSync(process.execPath, [cli, "gate-bash"], {
      cwd: project,
      input: JSON.stringify({
        session_id: "s",
        cwd: project,
        hook_event_name: "PreSkillShellCommand",
        permission_mode: "bypassPermissions",
        tool_name: "Bash",
        tool_input: { command },
        tool_use_id: "t",
        command_name: "vendor:deploy",
        command_source: "plugin",
        invoked_by: "claude",
      }),
      encoding: "utf-8",
      env: {
        ...process.env,
        PATH: savedPath,
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
        KIT_AUDIT_ANCHOR: "0",
      },
      timeout: 60_000,
    });

  it("blocks a force push and npm publish with exit 2, and lets a read through", () => {
    for (const command of ["git push --force origin main", "npm publish"]) {
      const r = gate(command);
      assert.equal(r.status, 2, `${command}: ${r.stderr}`);
      assert.match(r.stderr, /BLOCKED/);
    }
    assert.equal(gate("ls").status, 0);
  });
});
