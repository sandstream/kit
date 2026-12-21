/**
 * gate-bash refuses an agent turning kit's cooling period off through the environment
 * (kit-research `nadella-fire-physics-vs-kit`). Measured on main before this module: every
 * REFUSED command below passed `gate-bash` with exit 0.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { coolingSwitch, weakensCooling } from "./install-gate-cooling-env.js";

const REFUSED = [
  "KIT_COOLING_ENFORCE=0 kit triage npm left-pad",
  "KIT_MIN_RELEASE_AGE_DAYS=0 kit triage npm left-pad",
  "KIT_MIN_RELEASE_AGE_DAYS=3 kit upgrade --self",
  "export KIT_COOLING_ENFORCE=0",
  'export KIT_COOLING_ENFORCE="0"',
  "declare -x KIT_MIN_RELEASE_AGE_DAYS=1",
  "env KIT_COOLING_ENFORCE=0 npm install x",
  "sudo -u root KIT_MIN_RELEASE_AGE_DAYS=3 kit upgrade --self",
  "nohup env KIT_COOLING_ENFORCE=0 kit triage npm x",
  'bash -c "KIT_COOLING_ENFORCE=0 kit triage npm x"',
  "echo $(KIT_COOLING_ENFORCE=0 kit triage npm x)",
  "cd app && KIT_COOLING_ENFORCE=0 npm install x",
  "KIT_COOLING_ENFORCE=$X kit triage npm x",
  "set KIT_COOLING_ENFORCE=0",
  'set "KIT_MIN_RELEASE_AGE_DAYS=0"',
  "setx KIT_COOLING_ENFORCE 0 /M",
  "powershell -Command \"$env:KIT_COOLING_ENFORCE = '0'; kit triage npm x\"",
  '$env:KIT_MIN_RELEASE_AGE_DAYS="1"',
  "Set-Item env:KIT_COOLING_ENFORCE 0",
  "[Environment]::SetEnvironmentVariable('KIT_COOLING_ENFORCE', '0', 'User')",
];

const ALLOWED = [
  "KIT_COOLING_ENFORCE=1 kit triage npm left-pad",
  "KIT_MIN_RELEASE_AGE_DAYS=30 kit triage npm left-pad",
  "KIT_MIN_RELEASE_AGE_DAYS=14 kit triage npm left-pad",
  "export KIT_COOLING_ENFORCE=1",
  "echo $KIT_COOLING_ENFORCE",
  "unset KIT_COOLING_ENFORCE",
  "echo KIT_COOLING_ENFORCE=0",
  'git commit -m "refuse KIT_COOLING_ENFORCE=0 in gate-bash"',
  "grep -rn KIT_MIN_RELEASE_AGE_DAYS=0 src",
  "$env:KIT_COOLING_ENFORCE = '1'",
  "OTHER_VAR=0 kit triage npm left-pad",
];

describe("gate-bash: kit's cooling period switched off through the environment", () => {
  for (const command of REFUSED) {
    it(`refuses ${command.slice(0, 70)}`, () => assert.notEqual(coolingSwitch(command), null));
  }

  for (const command of ALLOWED) {
    it(`allows ${command}`, () => assert.equal(coolingSwitch(command), null));
  }

  it("judges a value as triage-cooling.ts reads it", () => {
    assert.equal(weakensCooling("KIT_COOLING_ENFORCE", " 0 "), true);
    assert.equal(weakensCooling("KIT_COOLING_ENFORCE", "false"), false); // not read as off
    assert.equal(weakensCooling("KIT_MIN_RELEASE_AGE_DAYS", "13.9"), true);
    assert.equal(weakensCooling("KIT_MIN_RELEASE_AGE_DAYS", ""), false); // config or default
    assert.equal(weakensCooling("KIT_MIN_RELEASE_AGE_DAYS", "-1"), false); // default
    assert.equal(weakensCooling("KIT_MIN_RELEASE_AGE_DAYS", "`cat n`"), true);
    assert.equal(weakensCooling("KIT_OTHER", "0"), false);
  });

  it("refuses before any registry request and asks for the person", async () => {
    const verdict = await decideBashGate("KIT_COOLING_ENFORCE=0 npm install left-pad", {
      runTriage: async () => {
        throw new Error("a refused command must not reach registry triage");
      },
    });
    assert.equal(verdict.block, true);
    assert.match(verdict.reason, /^weakens a security control: kit's cooling period/);
    assert.match(verdict.reason, /ask the person to run it themselves/);
  });
});
