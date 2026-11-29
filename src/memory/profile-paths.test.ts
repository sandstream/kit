import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { claudeProfileDir, codexProfileDir } from "./profile-paths.js";

function isolateProfiles(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), "kit-profile-paths-"));
  const names = ["HOME", "USERPROFILE", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "KIT_CODEX_DIR"];
  const original = new Map(names.map((name) => [name, process.env[name]]));
  t.after(() => {
    for (const [name, value] of original) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    rmTemp(home);
  });
  for (const name of names) delete process.env[name];
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  return home;
}

it("uses the default profiles when native selectors are absent or blank", (t) => {
  const home = isolateProfiles(t);
  assert.equal(claudeProfileDir(), join(home, ".claude"));
  assert.equal(codexProfileDir(), join(home, ".codex"));

  process.env.CLAUDE_CONFIG_DIR = " \t";
  process.env.CODEX_HOME = "\t ";
  assert.equal(claudeProfileDir(), join(home, ".claude"));
  assert.equal(codexProfileDir(), join(home, ".codex"));
});

it("keeps the exact selected native profile paths even when they are absent", (t) => {
  const home = isolateProfiles(t);
  const claude = join(home, " selected Claude profile ");
  const codex = join(home, " selected Codex profile ");
  process.env.CLAUDE_CONFIG_DIR = claude;
  process.env.CODEX_HOME = codex;
  assert.equal(existsSync(claude), false);
  assert.equal(existsSync(codex), false);
  assert.equal(claudeProfileDir(), claude);
  assert.equal(codexProfileDir(), codex);
});

it("gives the explicit Kit Codex override precedence over the native profile", (t) => {
  const home = isolateProfiles(t);
  const override = join(home, "explicit Kit Codex profile");
  process.env.CODEX_HOME = join(home, "selected Codex profile");
  process.env.KIT_CODEX_DIR = override;
  assert.equal(existsSync(override), false);
  assert.equal(codexProfileDir(), override);
});
