/**
 * Refusals that a carrier hid from `gate-bash`, found by the carrier property in
 * `src/gate-decision-properties.test.ts` (kit-research `lean-kernel-checker-diversity-vs-kit`).
 * Each command below runs the refused command when a shell runs it, and each one passed on main.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

const DENY_EVIL: GateDeps = {
  runTriage: async (type, target) => {
    const passed = !target.startsWith("evil");
    return { type, target, passed, output: passed ? "ok" : "CRITICAL: denied" };
  },
};

const CASES: [string, string][] = [
  // A POSIX single-quote escape ended the `sh -c` body the install check read.
  ["install", `sh -c 'sh -c '\\''npm install evil'\\'''`],
  ["install", `sh -c 'echo '\\''x'\\''; npm install evil'`],
  // Escaped backticks inside backticks are a nested substitution once the shell unescapes them.
  ["install", "echo `echo \\`npm install evil\\``"],
  ["irreversible", "echo `echo \\`git push --force\\``"],
  // The hook-bypass check never read `$(…)`, backticks or `cmd /c`.
  ["hook-bypass", 'echo "$(git commit --no-verify -m x)"'],
  ["hook-bypass", "echo `git commit --no-verify -m x`"],
  ["hook-bypass", "cmd /c git commit --no-verify -m x"],
  ["hook-bypass", 'sh -c "cmd /c git commit --no-verify -m x"'],
  ["hook-bypass", `sh -c "echo \\"\\$(git push --no-verify)\\""`],
  // The install-script-bypass check never read `$(…)` or backticks, nor a shell behind a wrapper.
  ["script-bypass", 'echo "$(npm config set ignore-scripts false)"'],
  ["script-bypass", "echo `npm config set ignore-scripts false`"],
  ["script-bypass", `env A=1 sh -c "npm config set ignore-scripts false"`],
  ["script-bypass", `sudo -u build bash -c 'echo x; npm config set ignore-scripts false'`],
];

describe("gate-bash reads refused commands through every carrier it knows", () => {
  for (const [kind, command] of CASES) {
    it(`${kind}: ${command}`, async () => {
      const verdict = await decideBashGate(command, DENY_EVIL);
      assert.equal(verdict.block, true, verdict.reason);
    });
  }
});
