/**
 * Antigravity started with its approvals off (kit-research omarchy-vs-kit): Omarchy's launcher and
 * its `ca` alias run `agy --dangerously-skip-permissions`, and gate-bash passed that command with
 * exit 0, although kit wires its gate into Antigravity and refuses the same flag on other agents.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { nestedAgentBypass } from "./nested-agent-bypass.js";

describe("nested agent with approvals off: Antigravity", () => {
  for (const command of [
    "agy --dangerously-skip-permissions",
    'agy -p "fix the test" --dangerously-skip-permissions',
    'agy --dangerously-skip-permissions --prompt-interactive "review"',
    "agy --dangerously-skip-permissions=true",
    "/usr/local/bin/agy --dangerously-skip-permissions",
    "agy.cmd --dangerously-skip-permissions",
    `sh -c 'agy --dangerously-skip-permissions'`,
    "herdr pane new --kind agy -- --dangerously-skip-permissions",
  ]) {
    it(`refuses: ${command}`, async () => {
      assert.equal(nestedAgentBypass(command)?.agent, "agy");
      const verdict = await decideBashGate(command);
      assert.equal(verdict.block, true);
      assert.match(verdict.reason, /starts a nested agent with its approvals off \(agy /);
    });
  }

  for (const command of [
    "agy",
    'agy -p "explain this repository"',
    "agy --mode plan",
    "agy --mode auto",
    'agy -p "x" -- --dangerously-skip-permissions',
    "agy models",
  ]) {
    it(`allows: ${command}`, () => assert.equal(nestedAgentBypass(command), null));
  }
});
