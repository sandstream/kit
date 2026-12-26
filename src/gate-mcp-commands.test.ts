/**
 * kit-research `agentic-crafting-table-vs-kit`: a force push sent through an MCP tool, or typed into
 * another terminal by one, passed every kit gate, and so did that app's merge and deployment approval.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createCliContractFixture } from "./cli-contract.test-support.js";
import { mcpGateRefusal } from "./gate-mcp.js";
import { mcpCallCommands } from "./gate-mcp-commands.js";

const TABLE = "mcp__crafting_table__workspace_run";
const typed = (data: string) => ({ action: "terminal.input", nodeId: "t1", arguments: { data } });
const action = (actionId: string) => ({ action: "resource.action", arguments: { actionId } });

const READ: [name: string, tool: string, input: unknown, commands: string[]][] = [
  ["a command", "mcp__a__start_process", { command: "git push" }, ["git push"]],
  ["another spelling", "mcp__a__run", { shell_command: "ls", commandLine: "id" }, ["ls", "id"]],
  [
    "a program with its arguments",
    "mcp__a__run",
    { cmd: "git", args: ["commit", "-m", "it's in"] },
    ["git commit -m 'it'\\''s in'"],
  ],
  ["an argument list", "mcp__a__run", { command: ["rm", "-rf", "a b"] }, ["rm -rf 'a b'"]],
  ["several commands", "mcp__a__run", { commands: ["ls", "id"] }, ["ls", "id"]],
  ["a nested command", "mcp__a__run", { steps: [{ do: { cmd: "ls" } }] }, ["ls"]],
  ["arguments sent as text", "mcp__a__run", '{"command":"ls"}', ["ls"]],
  ["typed text", TABLE, typed("cd /srv\rgit push\r"), ["cd /srv", "git push"]],
  ["a goal's check", "mcp__crafting_table__goal_set", { check: ["npm", "test"] }, ["npm test"]],
  ["no command", "mcp__a__note", { text: "git push", title: "command" }, []],
  ["an object under the name", TABLE, { command: { type: "item.add" } }, []],
  ["text that is no JSON", "mcp__a__run", "command: ls", []],
];

describe("gate-mcp: commands in the arguments", () => {
  for (const [name, tool, input, commands] of READ)
    it(`reads ${name}`, () => assert.deepEqual(mcpCallCommands(tool, input), commands));

  it("leaves a merge, a deployment and an automatic one to the person", () => {
    const refusal = (tool_input: unknown) => mcpGateRefusal({ tool_name: TABLE, tool_input }) ?? "";
    assert.match(refusal(action("pr.merge")), /merges a pull request.*person's decision/);
    assert.match(refusal(action("rollout.approve")), /approves a deployment/);
    const deploy = (operation: string) => ({
      action: "github.rollout.autoDeploy",
      arguments: { operation },
    });
    assert.match(refusal(deploy("set")), /automatic merge and deployment/);
    for (const input of [deploy("options"), action("pr.comments"), typed("y\r")])
      assert.equal(refusal(input), "");
  });

  it("judges them as gate-bash does, in the hook", (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const run = (tool_name: string, tool_input: unknown) =>
      fixture.run(["gate-mcp"], JSON.stringify({ tool_name, tool_input }));
    for (const [tool, input] of [
      [TABLE, typed("git push --force origin main\r")],
      ["mcp__shell__start_process", { command: "git push --force origin main" }],
    ] as const) {
      const refused = run(tool, input);
      assert.equal(refused.status, 2, refused.stdout + refused.stderr);
      assert.match(refused.stderr, /cannot be undone: force push/);
    }
    for (const input of [{ command: "npm test" }, { command: "view", path: "a.ts" }, { q: "x" }]) {
      const passed = run("mcp__shell__start_process", input);
      assert.equal(passed.status, 0, passed.stdout + passed.stderr);
    }
    const prose = run(TABLE, typed("It's done. Don't use git push --force here.\r"));
    assert.equal(prose.status, 0, prose.stderr);
  });
});
