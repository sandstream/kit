/**
 * OpenCode started with its approvals off (kit-research attack-detection-rules-catalog-vs-kit:
 * `opencode run --auto` and its two hidden aliases passed gate-bash with exit 0, although kit wires
 * its gate into OpenCode). https://opencode.ai/docs/cli/commands/ documents `opencode run --auto`:
 * "Auto-approve permissions that are not explicitly denied." The CLI's source (sst/opencode
 * 6f46fd53, packages/cli/src/commands/commands.ts) gives the root command and `run` the same
 * `--auto` flag, plus `--yolo` and `--dangerously-skip-permissions` as hidden flags that
 * handlers/run.ts treats as `--auto`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { nestedAgentBypass, nestedAgentCli } from "./nested-agent-bypass.js";

const REFUSED: Array<[string, string]> = [
  ['opencode run --auto "Fix the failing test"', "--auto"],
  ['opencode run --yolo "x"', "--yolo"],
  ['opencode run --dangerously-skip-permissions "x"', "--dangerously-skip-permissions"],
  ["opencode --auto", "--auto"],
  ["opencode ~/code/project --yolo", "--yolo"],
  ['opencode run --auto=true "x"', "--auto=true"],
  ['npx -y @opencode/cli run --auto "x"', "--auto"],
  ['npx opencode-ai@latest run --yolo "x"', "--yolo"],
  [`sh -c 'opencode run --auto "x"'`, "--auto"],
  ['env OPENCODE_DB=:memory: opencode run --auto "x"', "--auto"],
  [
    '/usr/local/bin/opencode run --dangerously-skip-permissions "x"',
    "--dangerously-skip-permissions",
  ],
  ['opencode.cmd run --auto "x"', "--auto"],
  ['opencode2 run --auto "x"', "--auto"],
  ["herdr pane new --kind opencode -- run --auto x", "--auto"],
  ["herdr pane new -- opencode run --yolo x", "--yolo"],
];

describe("nested agent with approvals off: OpenCode", () => {
  for (const [command, flag] of REFUSED) {
    it(`refuses: ${command}`, async () => {
      const found = nestedAgentBypass(command);
      assert.equal(found?.agent, "opencode");
      assert.equal(found?.flag, flag);
      const verdict = await decideBashGate(command);
      assert.equal(verdict.block, true);
      assert.match(verdict.reason, /starts a nested agent with its approvals off \(opencode /);
      assert.match(verdict.reason, /Drop the flag/);
    });
  }

  for (const command of [
    "opencode",
    "opencode ~/code/my-project",
    'opencode run "Explain this repository"',
    'opencode run --agent build "Fix the failing test"',
    "opencode run -- --auto",
    'opencode run "do not pass --auto"',
    "opencode uninstall --force",
    "opencode --version",
  ]) {
    it(`allows: ${JSON.stringify(command)}`, async () => {
      assert.equal(nestedAgentBypass(command), null);
      assert.equal((await decideBashGate(command)).block, false);
    });
  }

  it("names OpenCode behind its command words and npm packages", () => {
    assert.equal(nestedAgentCli("opencode"), "opencode");
    assert.equal(nestedAgentCli("C:\\Tools\\OpenCode.exe"), "opencode");
    assert.equal(nestedAgentCli("@opencode/cli@2.4.1"), "opencode");
    assert.equal(nestedAgentCli("opencode-ai"), "opencode");
    assert.equal(nestedAgentCli("opencode-ai@latest"), "opencode");
    // A version is read off a package name, never off a directory in a path.
    assert.equal(nestedAgentCli("C:\\Users\\me@corp\\bin\\opencode.exe"), "opencode");
  });
});
