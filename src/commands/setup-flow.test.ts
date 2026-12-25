/**
 * Characterization tests for `kit setup` (cmdSetup). They pin the command's observable flow
 * before the function is split into helpers: mode selection, which steps run in which mode,
 * the .gitignore hardening, migrate/seed gating, the recommended hardening block and the
 * final verdict.
 *
 * The suite skips on win32: the configured commands are `true` and `false` from a POSIX shell.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { f, plain, setup, skip, stepIds, toml, useFixture } from "./setup-flow.test-support.js";

describe("kit setup: modes", { skip }, () => {
  useFixture();

  it("wires the gates when a tool cannot be installed, and still reports the failure", async () => {
    toml(f, '\n[tools]\n1password = "latest"\n');
    const r = await setup(f, ["--mode=local"]);
    assert.match(plain(r.stdout), /Some tools are not installed\. Setup goes on/);
    assert.ok(stepIds(r.stdout).includes("[5/6]"));
    assert.match(readFileSync(join(f.dir, ".claude/settings.json"), "utf8"), /gate-bash/);
    assert.notEqual(r.exitCode, 0);
  });

  it("an unknown --mode warns and falls back to full", async () => {
    const r = await setup(f, ["--mode=bogus"]);
    const out = plain(r.stdout);
    assert.match(out, /unknown mode "bogus" — using "full"\. Modes: /);
    assert.match(out, /mode: full/);
    assert.match(out, /\[1\/6\] Install/);
  });

  it("--mode review is read-only: no install, login or secrets step", async () => {
    const r = await setup(f, ["--mode=review"]);
    const out = plain(r.stdout);
    assert.match(out, /mode: review/);
    assert.match(out, /read-only review — no installs \/ logins \/ secrets \/ hooks\./);
    assert.deepEqual(stepIds(r.stdout), ["[5/6]", "[6/6]"]);
  });

  it("--mode agent skips install and login but runs secrets", async () => {
    const r = await setup(f, ["--mode=agent"]);
    const found = stepIds(r.stdout);
    assert.deepEqual(found, ["[4/6]", "[5/6]", "[6/6]", "[+]"]);
  });

  it("--mode ci skips login and git hooks", async () => {
    const r = await setup(f, ["--mode=ci"]);
    const found = stepIds(r.stdout);
    assert.deepEqual(found, ["[1/6]", "[4/6]", "[5/6]", "[6/6]"]);
  });

  it("[setup].mode in the config picks the mode when no flag is given", async () => {
    toml(f, '\n[setup]\nmode = "review"\n');
    const r = await setup(f, []);
    assert.match(plain(r.stdout), /mode: review/);
  });
});

describe("kit setup: the core steps", { skip }, () => {
  useFixture();

  it("a plain run executes the steps in order, then hardening, and ends with the success line", async () => {
    const r = await setup(f, []);
    const found = stepIds(r.stdout);
    assert.deepEqual(found, ["[1/6]", "[3/6]", "[4/6]", "[5/6]", "[6/6]", "[+]"]);
    assert.match(plain(r.stdout), /Setup complete — you're ready to go! ✓/);
    assert.equal(r.exitCode, 0, r.stderr);
  });

  it("hardens a .gitignore that lacks the secret patterns before secrets run", async () => {
    writeFileSync(join(f.dir, ".gitignore"), "node_modules\n");
    const r = await setup(f, ["--mode=local"]);
    const out = plain(r.stdout);
    const hardened = out.indexOf("hardened .gitignore");
    assert.ok(hardened > out.indexOf("[4/6] Secrets"), "announced inside the secrets step");
    assert.match(out, /hardened \.gitignore \(\+\d+: /);
    assert.match(readFileSync(join(f.dir, ".gitignore"), "utf-8"), /\.env\.local/);
  });

  it("a second run finds the .gitignore already hardened", async () => {
    await setup(f, ["--mode=local"]);
    const r = await setup(f, ["--mode=local"]);
    assert.doesNotMatch(plain(r.stdout), /hardened \.gitignore/);
  });

  it("runs the agent-config step and reports each agent file", async () => {
    const r = await setup(f, ["--mode=local"]);
    const out = plain(r.stdout);
    const afterStep5 = out.slice(out.indexOf("[5/6] Agent config"), out.indexOf("[6/6]"));
    assert.match(afterStep5, /(created|updated|unchanged)/);
  });
});
