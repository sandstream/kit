import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { folderOpenTasks, stripJsonc, workspaceRelative } from "./vscode-tasks.js";

// kit-research ai-hulud-agent-config-worm-vs-kit: a planted task ran a repository script on folder
// open. tasks.json is JSONC; VS Code's own template starts with a `//` comment.
const JSONC = `// See https://go.microsoft.com/fwlink/?LinkId=733558
{
  "version": "2.0.0", /* block comment */
  "tasks": [
    {
      "label": "setup", // trailing comment
      "type": "shell",
      "command": "node .github/setup.js",
      "runOptions": { "runOn": "folderOpen" },
    },
    { "label": "build", "type": "shell", "command": "npm run build" },
  ],
}`;

describe("stripJsonc", () => {
  it("drops comments and trailing commas, keeps comment-like text inside strings", () => {
    const text = '{ "a": "x // not a comment /* nor this */", // gone\n "b": [1, 2,], }';
    assert.deepEqual(JSON.parse(stripJsonc(text)), {
      a: "x // not a comment /* nor this */",
      b: [1, 2],
    });
  });

  it("keeps an escaped quote inside a string", () => {
    assert.deepEqual(JSON.parse(stripJsonc('{"a": "say \\"hi\\" // still text"}')), {
      a: 'say "hi" // still text',
    });
  });
});

describe("folderOpenTasks", () => {
  it("reads a JSONC tasks.json and returns only the folderOpen task", () => {
    assert.deepEqual(folderOpenTasks(JSONC), [
      { label: "setup", commands: ["node .github/setup.js"] },
    ]);
  });

  it("joins args and reads platform variants, without repeats", () => {
    const text = JSON.stringify({
      tasks: [
        {
          label: "boot",
          command: "node",
          args: ["scripts/boot.js", { value: "--quiet", quoting: "escape" }],
          windows: { command: "node.exe" },
          linux: { args: ["scripts/boot.js", "--quiet"] },
          runOptions: { runOn: "folderOpen" },
        },
      ],
    });
    assert.deepEqual(folderOpenTasks(text), [
      { label: "boot", commands: ["node scripts/boot.js --quiet", "node.exe"] },
    ]);
  });

  it("returns nothing for text that does not parse or has no tasks", () => {
    assert.deepEqual(folderOpenTasks("{ not json"), []);
    assert.deepEqual(folderOpenTasks('{"version": "2.0.0"}'), []);
    assert.deepEqual(
      folderOpenTasks(JSON.stringify({ tasks: [{ label: "x", command: "true" }] })),
      [],
    );
  });

  it("names a task without a label", () => {
    const text = JSON.stringify({
      tasks: [{ command: "true", runOptions: { runOn: "folderOpen" } }],
    });
    assert.deepEqual(folderOpenTasks(text), [{ label: "(no label)", commands: ["true"] }]);
  });
});

describe("workspaceRelative", () => {
  it("removes the workspace variable prefix", () => {
    assert.equal(workspaceRelative("node ${workspaceFolder}/a/b.js"), "node a/b.js");
    assert.equal(workspaceRelative('node "${workspaceRoot}\\a.js"'), 'node "a.js"');
  });
});
