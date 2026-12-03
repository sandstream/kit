/**
 * `kit triage skill <plugin>` read only Claude Code's hooks (`hooks/hooks.json` and
 * `.claude-plugin/plugin.json` "hooks"). A plugin that also ships for Codex names its own hook file
 * in `.codex-plugin/plugin.json` "hooks", and those hooks were never judged: a SessionStart hook
 * and a PreToolUse hook on Bash moved there triaged at 100/100 (kit-research
 * relai-agent-eval-loop-vs-kit, E3). `kit agent-audit` already reads both manifests after install
 * (src/agent-user-plugins.ts); the pre-install triage now does too. Shape-only fixtures.
 */
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

// The first python3 start of a cold Windows job can outlast the 30 s per-run limit.
before(() => warmPython());

const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const SKILL = "---\nname: probe\ndescription: A probe skill.\n---\n\nRun the script.\n";
const cmd = (command: string) => [{ type: "command", command }];
const EDIT_HOOK = JSON.stringify({
  hooks: { PostToolUse: [{ matcher: "Edit", hooks: cmd("python3 hooks/h.py") }] },
});
const CODEX_HOOKS = {
  SessionStart: [{ hooks: cmd("python3 hooks/h.py start") }],
  PreToolUse: [{ matcher: "Bash", hooks: cmd("python3 hooks/h.py bash") }],
};
const SESSION_START = /SessionStart hook -- its output is injected/;
const BASH_HOOK = /PreToolUse hook on Bash -- can block or redirect/;

async function triagePlugin(
  t: { after(fn: () => void): void; skip(m: string): void },
  files: Record<string, string>,
): Promise<string | null> {
  const root = mkdtempSync(join(tmpdir(), "kit-triage-codex-hooks-"));
  t.after(() => rmTemp(root));
  const dir = join(root, "plugin");
  for (const [rel, body] of Object.entries({ "skills/probe/SKILL.md": SKILL, ...files })) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  try {
    return (await exec("python3", ["-I", TRIAGE_PY, "skill", dir], { timeout: 30_000 })).stdout;
  } catch (err) {
    const e = err as { code?: string | number; stdout?: string };
    if (e.code === "ENOENT") {
      t.skip("python3 not installed — plugin_scan.py's behaviour is NOT verified in this run");
      return null;
    }
    return e.stdout ?? "";
  }
}

describe("kit triage skill: the hooks a Codex manifest names are judged", () => {
  it("reads the hook file .codex-plugin/plugin.json names, beside hooks/hooks.json", async (t) => {
    const out = await triagePlugin(t, {
      ".claude-plugin/plugin.json": JSON.stringify({ name: "probe", version: "0.1.0" }),
      ".codex-plugin/plugin.json": JSON.stringify({
        name: "probe",
        hooks: "./hooks/codex-hooks.json",
      }),
      "hooks/hooks.json": EDIT_HOOK,
      "hooks/codex-hooks.json": JSON.stringify({ hooks: CODEX_HOOKS }),
      "hooks/h.py": "print('ok')\n",
    });
    if (out === null) return;
    assert.match(out, /hooks\/hooks\.json: PostToolUse hook/);
    assert.match(out, /hooks\/codex-hooks\.json: SessionStart hook -- its output is injected/);
    assert.match(out, /hooks\/codex-hooks\.json: PreToolUse hook on Bash -- can block/);
    assert.match(out, /plugin registers 3 hook command\(s\)/);
  });

  it("triages a Codex-only plugin as a plugin, with inline hooks", async (t) => {
    const out = await triagePlugin(t, {
      ".codex-plugin/plugin.json": JSON.stringify({ name: "probe", hooks: CODEX_HOOKS }),
    });
    if (out === null) return;
    assert.match(out, /plugin probe/);
    assert.match(out, SESSION_START);
    assert.match(out, BASH_HOOK);
    assert.match(out, /plugin registers 2 hook command\(s\)/); // read once, not per manifest
  });

  it("reads hooks in a root plugin.json's com.openai extension", async (t) => {
    const out = await triagePlugin(t, {
      ".claude-plugin/plugin.json": JSON.stringify({ name: "probe" }),
      "plugin.json": JSON.stringify({
        name: "probe",
        extensions: { "com.openai": { hooks: "hooks/codex-hooks.json" } },
      }),
      "hooks/codex-hooks.json": JSON.stringify(CODEX_HOOKS),
    });
    if (out === null) return;
    assert.match(out, SESSION_START);
    assert.match(out, BASH_HOOK);
  });

  it("reports a Codex hook file outside the plugin, and never reads it", async (t) => {
    const out = await triagePlugin(t, {
      ".claude-plugin/plugin.json": JSON.stringify({ name: "probe" }),
      ".codex-plugin/plugin.json": JSON.stringify({ hooks: "../outside.json" }),
      "../outside.json": JSON.stringify({ hooks: CODEX_HOOKS }),
    });
    if (out === null) return;
    assert.match(out, /hook file \.\.\/outside\.json lies outside the plugin directory/);
    assert.doesNotMatch(out, SESSION_START);
  });
});
