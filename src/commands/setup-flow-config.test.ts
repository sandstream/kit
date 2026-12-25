/** `kit setup`: the commands configured in `[setup]` and the recommended profile. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { f, plain, setup, skip, toml, useFixture } from "./setup-flow.test-support.js";

describe("kit setup: configured commands", { skip }, () => {
  useFixture();

  it("runs [setup].install after the toolchain install", async () => {
    toml(f, '\n[setup]\ninstall = "true"\n');
    const r = await setup(f, ["--mode=local"]);
    const out = plain(r.stdout);
    assert.match(out, /\$ true\n\s+✓ deps installed/);
    assert.ok(out.indexOf("deps installed") < out.indexOf("[3/6] Login"));
  });

  it("skips migrate and seed by default and names the command", async () => {
    toml(f, '\n[setup]\nmigrate = "true"\nseed = "true"\n');
    const r = await setup(f, ["--mode=local"]);
    const out = plain(r.stdout);
    assert.match(
      out,
      /Skipping migrate\/seed \(may mutate a real DB\)\. Run deliberately: true {2}· {2}true/,
    );
    assert.match(out, /kit setup --with-migrate/);
    assert.doesNotMatch(out, /\[\+\] Migrate \/ seed/);
  });

  it("--with-migrate runs migrate and then seed", async () => {
    toml(f, '\n[setup]\nmigrate = "true"\nseed = "true"\n');
    const r = await setup(f, ["--mode=local", "--with-migrate"]);
    const out = plain(r.stdout);
    assert.match(out, /\[\+\] Migrate \/ seed/);
    assert.match(out, /✓ migrate/);
    assert.match(out, /✓ seed/);
    assert.ok(out.indexOf("✓ migrate") < out.indexOf("✓ seed"));
  });

  it("a failing [setup].verify prints the issues line and exits 1", async () => {
    toml(f, '\n[setup]\nverify = "false"\n');
    const r = await setup(f, []);
    const out = plain(r.stdout);
    assert.match(out, /\[\+\] Verify build/);
    assert.match(out, /✗ false \(exit 1\)/);
    assert.match(out, /Setup finished with issues\. Run kit check to see what's left\./);
    assert.equal(r.exitCode, 1);
  });

  it("a failing [setup].install is reported but does not stop setup or change the verdict", async () => {
    toml(f, '\n[setup]\ninstall = "false"\n');
    const r = await setup(f, []);
    const out = plain(r.stdout);
    assert.match(out, /✗ deps installed \(exit 1\)/);
    assert.match(out, /\[6\/6\] Verify/);
    assert.match(out, /Setup complete — you're ready to go! ✓/);
  });
});

describe("kit setup: recommended profile", { skip }, () => {
  useFixture();

  it("the full mode adds the hardening block after verify", async () => {
    const r = await setup(f, []);
    const out = plain(r.stdout);
    assert.match(out, /Recommended profile on — memory \+ git hooks wired after the core steps\./);
    assert.ok(out.indexOf("[6/6] Verify") < out.indexOf("[+] Recommended hardening"));
  });

  it("--minimal and --no-recommended leave the hardening block out", async () => {
    for (const flag of ["--minimal", "--no-recommended"]) {
      const r = await setup(f, [flag]);
      const out = plain(r.stdout);
      assert.doesNotMatch(out, /Recommended hardening/, flag);
      assert.doesNotMatch(out, /Recommended profile on/, flag);
    }
  });

  it("--recommended turns the hardening block on in a mode that defaults it off", async () => {
    const r = await setup(f, ["--mode=local", "--recommended"]);
    assert.match(plain(r.stdout), /\[\+\] Recommended hardening/);
  });

  it("a non-interactive run without a flag follows the mode's default", async () => {
    const r = await setup(f, ["--mode=ci"]);
    assert.doesNotMatch(plain(r.stdout), /Recommended hardening/);
  });
});
