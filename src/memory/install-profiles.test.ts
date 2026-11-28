import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { rmTemp } from "../temp-cleanup.test-support.js";
import {
  allMemoryHooksLiveness,
  getClaudeSettingsPath,
  getCodexHooksPath,
  inspectMemoryHooksLiveness,
  installCodexMemoryHooks,
  installMemoryHooks,
  installStatusline,
  uninstallCodexMemoryHooks,
  uninstallMemoryHooks,
  uninstallStatusline,
} from "./install.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-memory-hook-profile-"));
  const home = join(root, "home");
  const env = [
    "HOME",
    "USERPROFILE",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "KIT_CLAUDE_DIR",
    "KIT_CODEX_DIR",
    "KIT_CLAUDE_SETTINGS",
    "KIT_CODEX_HOOKS",
    "KIT_MEMORY_HOOK_MARKER",
    "KIT_CODEX_MEMORY_HOOK_MARKER",
  ];
  const before = env.map((key) => [key, process.env[key]] as const);
  t.after(() => {
    for (const [key, value] of before) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmTemp(root);
  });
  for (const key of env) delete process.env[key];
  Object.assign(process.env, { HOME: home, USERPROFILE: home });
  for (const path of [join(home, ".claude"), join(home, ".codex"), join(home, ".kit")])
    mkdirSync(path, { recursive: true });
  const defaultClaude = getClaudeSettingsPath();
  const defaultCodex = getCodexHooksPath();
  const original = '{"label":"default fixture"}\n';
  writeFileSync(defaultClaude, original);
  writeFileSync(defaultCodex, original);
  const select = (name: string) => {
    process.env.CLAUDE_CONFIG_DIR = join(root, name, "claude");
    process.env.CODEX_HOME = join(root, name, "codex");
  };
  return { root, home, defaultClaude, defaultCodex, original, select };
}

it("installs, checks and removes hooks only in the selected profiles", (t) => {
  const { select, defaultClaude, defaultCodex, original } = fixture(t);
  select("active");
  const claude = getClaudeSettingsPath();
  const codex = getCodexHooksPath();
  assert.equal(claude, join(process.env.CLAUDE_CONFIG_DIR!, "settings.json"));
  assert.equal(codex, join(process.env.CODEX_HOME!, "hooks.json"));
  assert.equal(installMemoryHooks().added.length, 3);
  assert.equal(installCodexMemoryHooks().added.length, 2);
  assert.equal(installStatusline().status, "added");
  assert.equal(allMemoryHooksLiveness().present.length, 5);
  assert.equal(inspectMemoryHooksLiveness().installed, true);
  assert.equal(inspectMemoryHooksLiveness().present, 5);
  assert.match(readFileSync(claude, "utf8"), /"statusLine"/);
  assert.match(readFileSync(codex, "utf8"), /memory hook session-end-codex/);

  select("other");
  assert.equal(allMemoryHooksLiveness().everInstalled, false);
  assert.equal(inspectMemoryHooksLiveness().installed, false);
  assert.deepEqual(uninstallMemoryHooks().removed, []);
  assert.deepEqual(uninstallCodexMemoryHooks().removed, []);
  select("active");
  assert.equal(inspectMemoryHooksLiveness().present, 5);

  writeFileSync(codex, '{"label":"active fixture"}\n');
  assert.equal(inspectMemoryHooksLiveness().missing.length, 2);
  assert.equal(installCodexMemoryHooks().added.length, 2);
  assert.equal(uninstallMemoryHooks().removed.length, 3);
  assert.equal(uninstallCodexMemoryHooks().removed.length, 2);
  assert.equal(uninstallStatusline().removed, true);
  assert.equal(inspectMemoryHooksLiveness().installed, false);
  assert.equal(JSON.parse(readFileSync(codex, "utf8")).label, "active fixture");
  assert.equal(readFileSync(defaultClaude, "utf8"), original);
  assert.equal(readFileSync(defaultCodex, "utf8"), original);
});

it("keeps default install markers and existing Kit file overrides", (t) => {
  const { root, home, select } = fixture(t);
  writeFileSync(join(home, ".kit", ".memory-hooks-installed"), "legacy marker\n");
  writeFileSync(join(home, ".kit", ".memory-hooks-codex-installed"), "legacy marker\n");
  assert.equal(inspectMemoryHooksLiveness().missing.length, 5);
  select("active");
  assert.equal(inspectMemoryHooksLiveness().installed, false);
  assert.equal(inspectMemoryHooksLiveness({ home }).missing.length, 5);

  process.env.KIT_CLAUDE_DIR = join(root, "index-only");
  assert.equal(getClaudeSettingsPath(), join(process.env.CLAUDE_CONFIG_DIR!, "settings.json"));
  process.env.KIT_CLAUDE_SETTINGS = join(root, "claude-override.json");
  assert.equal(getClaudeSettingsPath(), process.env.KIT_CLAUDE_SETTINGS);
  process.env.KIT_CODEX_DIR = join(root, "codex-override");
  assert.equal(getCodexHooksPath(), join(process.env.KIT_CODEX_DIR, "hooks.json"));
  process.env.KIT_CODEX_HOOKS = join(root, "codex-override.json");
  assert.equal(getCodexHooksPath(), process.env.KIT_CODEX_HOOKS);
});
