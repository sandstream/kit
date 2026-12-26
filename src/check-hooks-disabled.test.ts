/**
 * kit-research `upstream-watch-2026-12-21` (item 3): `"disableAllHooks": true` in
 * `~/.claude/settings.json` turned off a project's hooks in Claude Code 2.1.353, and no `kit check`
 * row said so. Gemini CLI's `hooksConfig.enabled: false` does the same ("When disabled, no hooks
 * will be executed", geminicli.com/docs/reference/configuration).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { agentSettingsRows, checkHooksDisabled } from "./check-hooks-disabled.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const OFF = { disableAllHooks: true };
const GEMINI_GATE = {
  hooks: {
    BeforeTool: [
      { matcher: "", hooks: [{ type: "command", command: "kit gate-bash --format gemini" }] },
    ],
  },
};

function box(t: { after(fn: () => void): void }, files: Record<string, unknown>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-hooks-disabled-"));
  t.after(() => rmTemp(dir));
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(dir, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, typeof body === "string" ? body : JSON.stringify(body));
  }
  const root = join(dir, "proj");
  const home = join(dir, "home");
  mkdirSync(root, { recursive: true });
  mkdirSync(home, { recursive: true });
  const opts = {
    home,
    env: {},
    platform: "linux" as const,
    managedDirs: [join(dir, "managed")],
    geminiSystem: [
      join(dir, "gsys", "system-defaults.json"),
      join(dir, "gsys", "settings.json"),
    ] as [string, string],
  };
  return { dir, root, opts };
}

describe("checkHooksDisabled for Claude Code", () => {
  it("fails high when the user settings turn every Claude Code hook off, naming the file", (t) => {
    const s = box(t, { "home/.claude/settings.json": OFF });
    const row = checkHooksDisabled(s.root, s.opts);
    assert.equal(row.name, "agent hooks disabled");
    assert.equal(row.status, "fail");
    assert.equal(row.severity, "high");
    assert.match(row.detail, /"disableAllHooks": true in ~\/\.claude\/settings\.json/);
    assert.match(row.suggestion ?? "", /A person decides: remove "disableAllHooks"/);
  });

  for (const file of ["proj/.claude/settings.json", "proj/.claude/settings.local.json"]) {
    it(`fails when ${file} sets disableAllHooks`, (t) => {
      const s = box(t, { [file]: OFF });
      const row = checkHooksDisabled(s.root, s.opts);
      assert.equal(row.status, "fail");
      assert.ok(row.detail.includes(file.slice("proj/".length)), row.detail);
    });
  }

  it("reads the user file from $CLAUDE_CONFIG_DIR when it is set", (t) => {
    const s = box(t, { "cfg/settings.json": OFF, "home/.claude/settings.json": {} });
    const row = checkHooksDisabled(s.root, {
      ...s.opts,
      env: { CLAUDE_CONFIG_DIR: join(s.dir, "cfg") },
    });
    assert.equal(row.status, "fail");
    assert.match(row.detail, /\$CLAUDE_CONFIG_DIR\/settings\.json/);
  });

  it("fails on a managed settings file and on a managed-settings.d drop-in", (t) => {
    const s = box(t, { "managed/managed-settings.d/10-off.json": OFF });
    const row = checkHooksDisabled(s.root, s.opts);
    assert.equal(row.status, "fail");
    assert.match(row.detail, /10-off\.json/);
  });

  it("passes, and names the shadowed file, when a higher-precedence file sets false", (t) => {
    const s = box(t, {
      "home/.claude/settings.json": OFF,
      "proj/.claude/settings.local.json": { disableAllHooks: false },
    });
    const row = checkHooksDisabled(s.root, s.opts);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /~\/\.claude\/settings\.json \(Claude Code\) is overridden/);
  });

  it("passes when no file sets it, and a file that does not parse sets nothing", (t) => {
    const s = box(t, {
      "home/.claude/settings.json": { disableAllHooks: false },
      "proj/.claude/settings.json": '{ "disableAllHooks": true,',
    });
    const row = checkHooksDisabled(s.root, s.opts);
    assert.equal(row.status, "pass");
    assert.equal(row.detail, "no settings file turns agent hooks off");
  });
});

describe("checkHooksDisabled for Gemini CLI", () => {
  it("fails when Gemini CLI's hooksConfig.enabled is false where kit's Gemini gate is wired", (t) => {
    const s = box(t, {
      "proj/.gemini/settings.json": GEMINI_GATE,
      "home/.gemini/settings.json": { hooksConfig: { enabled: false } },
    });
    const row = checkHooksDisabled(s.root, s.opts);
    assert.equal(row.status, "fail");
    assert.match(
      row.detail,
      /Gemini CLI: "hooksConfig": \{ "enabled": false \} in ~\/\.gemini\/settings\.json/,
    );
  });

  it("lets Gemini's system settings override the workspace, and ignores Gemini with no kit gate", (t) => {
    const wired = box(t, {
      "proj/.gemini/settings.json": { ...GEMINI_GATE, hooksConfig: { enabled: false } },
      "gsys/settings.json": { hooksConfig: { enabled: true } },
    });
    assert.equal(checkHooksDisabled(wired.root, wired.opts).status, "pass");
    const bare = box(t, { "proj/.gemini/settings.json": { hooksConfig: { enabled: false } } });
    assert.equal(checkHooksDisabled(bare.root, bare.opts).status, "pass");
  });

  it("is one of kit check's host rows, after the sandbox network row", () => {
    const names = agentSettingsRows(process.cwd()).map((r) => r.name);
    assert.deepEqual(names, [
      "Claude Code sandbox network",
      "agent hooks disabled",
      "project MCP servers trusted unseen",
    ]);
  });
});
