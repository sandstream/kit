import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

describe("kit memory install --turn-end-needs (compiled CLI, temp HOME)", () => {
  let home: string;
  let env: NodeJS.ProcessEnv;
  const claude = () => join(home, "claude-settings.json");
  const codex = () => join(home, "codex-hooks.json");

  before(() => {
    home = mkdtempSync(join(tmpdir(), "kit-memory-install-"));
    env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      KIT_CLAUDE_SETTINGS: claude(),
      KIT_CODEX_HOOKS: codex(),
      KIT_CODEX_DIR: join(home, ".codex"),
      KIT_MEMORY_HOOK_MARKER: join(home, "marker"),
      KIT_CODEX_MEMORY_HOOK_MARKER: join(home, "marker-codex"),
      NO_COLOR: "1",
    };
  });
  after(() => rmTemp(home));

  const run = (...args: string[]) =>
    spawnSync(process.execPath, [CLI, "memory", ...args], { env, encoding: "utf8" });
  const stopCommands = (path: string): string[] => {
    const s = JSON.parse(readFileSync(path, "utf8")) as {
      hooks?: { Stop?: Array<{ hooks: Array<{ command: string }> }> };
    };
    return (s.hooks?.Stop ?? []).flatMap((g) => g.hooks.map((h) => h.command));
  };

  it("writes no Stop hook without the flag", () => {
    const r = run("install", "--no-statusline");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(stopCommands(claude()), []);
    assert.deepEqual(stopCommands(codex()), []);
  });

  it("writes it with the flag, once, and uninstall removes it", () => {
    for (let i = 0; i < 2; i++) {
      const r = run("install", "--no-statusline", "--turn-end-needs");
      assert.equal(r.status, 0, r.stderr);
    }
    assert.equal(stopCommands(claude()).length, 1);
    assert.ok(stopCommands(claude())[0].endsWith("memory hook turn-end"));
    assert.equal(stopCommands(codex()).length, 1);
    const u = run("uninstall");
    assert.equal(u.status, 0, u.stderr);
    assert.match(u.stdout, /removed Claude Code Stop hook/);
    assert.deepEqual(stopCommands(claude()), []);
  });
});
