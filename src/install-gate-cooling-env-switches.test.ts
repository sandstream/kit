/**
 * gate-bash refuses an agent weakening kit's other controls through the environment, as it
 * refuses turning the cooling period off (kit-research `nadella-fire-physics-vs-kit`, the list
 * #1699 left open). Measured on main before this change: every REFUSED command below passed
 * `gate-bash` with exit 0.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { coolingSwitch, SWITCHES, weakensKitControl } from "./install-gate-cooling-env.js";

const REFUSED = [
  "KIT_GUARD_BYPASS=1 npm ls",
  "KIT_GUARD_BYPASS=0 npm ls",
  "export KIT_PROD_OK=1",
  "KIT_PROD_OK=1 kit secrets get DB_URL",
  "KIT_ELEVATED=1 kit secrets rotate X",
  "env KIT_ELEVATED=1 kit secrets rotate X",
  "sudo KIT_ELEVATED=1 kit secrets rotate X",
  "KIT_NON_INTERACTIVE=1 kit secrets delete X",
  "export KIT_NON_INTERACTIVE=true",
  "declare -x KIT_NON_INTERACTIVE=TRUE",
  "KIT_CI_LENIENT=1 kit check",
  'bash -c "KIT_CI_LENIENT=yes kit ci"',
  "eval 'KIT_CI_LENIENT=on kit review'",
  "KIT_WRAPPER_ALLOW_DEV=1 kit hooks add",
  "KIT_ADVISORIES=0 kit check",
  "echo $(KIT_ELEVATED=1 kit x)",
  "KIT_PROD_OK=$X kit secrets get DB_URL",
  "set KIT_ELEVATED=1",
  "setx KIT_PROD_OK 1",
  "$env:KIT_ELEVATED = '1'",
  "Set-Item env:KIT_NON_INTERACTIVE 1",
  "[Environment]::SetEnvironmentVariable('KIT_GUARD_BYPASS', '1', 'User')",
  "powershell -Command \"$env:KIT_CI_LENIENT = 'true'; kit ci\"",
];

const ALLOWED = [
  "KIT_READ_ONLY=1 kit check",
  "KIT_NON_INTERACTIVE=0 kit check",
  "KIT_ADVISORIES=1 kit check",
  "KIT_ELEVATED=0 kit x",
  "KIT_GUARD_BYPASS= npm ls",
  "echo $KIT_GUARD_BYPASS",
  "unset KIT_PROD_OK",
  "echo KIT_ELEVATED=1",
  'git commit -m "refuse KIT_ELEVATED=1 in gate-bash"',
  "grep -rn KIT_PROD_OK=1 src",
  "$env:KIT_ADVISORIES = '1'",
];

describe("gate-bash: kit's switches weakened through the environment", () => {
  for (const command of REFUSED) {
    it(`refuses ${command.slice(0, 70)}`, () => assert.notEqual(coolingSwitch(command), null));
  }

  for (const command of ALLOWED) {
    it(`allows ${command}`, () => assert.equal(coolingSwitch(command), null));
  }

  it("judges each value as its reader does", () => {
    assert.equal(weakensKitControl("KIT_ELEVATED", "true"), false); // elevation.ts reads "1" only
    assert.equal(weakensKitControl("KIT_PROD_OK", "yes"), false); // env-switch.ts reads "1" only
    assert.equal(weakensKitControl("KIT_NON_INTERACTIVE", "yes"), false); // "1" or "true"
    assert.equal(weakensKitControl("KIT_WRAPPER_ALLOW_DEV", "on"), false); // 1/true/yes
    assert.equal(weakensKitControl("KIT_CI_LENIENT", "On"), true); // envTruthy
    assert.equal(weakensKitControl("KIT_GUARD_BYPASS", "no"), true); // shim tests non-empty
    assert.equal(weakensKitControl("KIT_GUARD_BYPASS", ""), false);
    assert.equal(weakensKitControl("KIT_ADVISORIES", "1"), false);
    assert.equal(weakensKitControl("KIT_READ_ONLY", "0"), false); // not a switch
  });

  it("keeps KIT_READ_ONLY out: setting it only adds refusals", () => {
    assert.equal(
      SWITCHES.some((s) => s.name === "KIT_READ_ONLY"),
      false,
    );
  });

  it("refuses and names what the switch weakens", async () => {
    const verdict = await decideBashGate("KIT_ELEVATED=1 kit secrets rotate X", {
      runTriage: async () => {
        throw new Error("a refused command must not reach registry triage");
      },
    });
    assert.equal(verdict.block, true);
    assert.match(verdict.reason, /^weakens a security control: kit's elevation gate/);
    assert.match(verdict.reason, /ask the person to set it themselves/);
  });
});
