import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { orcaApprovalRefusal, orcaStartsAgent } from "./gate-bash-orca.js";
import { childAgentStarts } from "./session-limits.js";

describe("Orca's command line", () => {
  for (const [starts, command] of [
    [1, "orca orchestration worker-start --task t --worktree new-child --agent codex"],
    [1, "orca-ide worktree create --name a --agent=codex --json"],
    [1, "orca agent launch --agent claude"],
    [1, "sh -c 'orca automations run 2f9e'"],
    [0, "orca orchestration worker-start --task t --terminal h1"],
    [0, "orca worktree create --name a"],
    [0, "orca worktree list --json"],
    [0, "orca orchestration check --run r1"],
    [0, "orca agent launch --help"],
  ] as const)
    it(`counts ${starts} agent start(s) in ${command}`, () =>
      assert.equal(childAgentStarts("Bash", { command }), starts));

  it("reads the two words of a command only next to each other", () => {
    assert.equal(orcaStartsAgent(["agent", "read", "--prompt", "launch"]), false);
  });

  it("refuses an agent's yes to another agent's permission prompt", () => {
    const at = (command: string) => orcaApprovalRefusal({ command, expansions: [] });
    assert.equal(
      at("orca orchestration approve --dispatch d")?.refusal,
      "answers a permission prompt",
    );
    assert.equal(at("orca orchestration deny --dispatch d"), null);
  });
});
