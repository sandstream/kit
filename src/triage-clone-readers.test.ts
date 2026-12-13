import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  alwaysOn,
  parseJsonc,
  readAider,
  readHooks,
  readInstructions,
  readMcp,
  readPlugins,
  readTasks,
  readWorkflows,
} from "./triage-clone-readers.js";
import { BOOT, tree } from "./triage-clone.test-support.js";

const RUN = `node ${BOOT}`;

describe("triage clone readers", () => {
  it("reads JSONC with comments and trailing commas, and front matter that is always on", () => {
    assert.deepEqual(parseJsonc('{ "a": "//x", /* c */ "b": [1,], }'), { a: "//x", b: [1] });
    assert.equal(alwaysOn("---\nalwaysApply: true\n---\nx"), true);
    assert.equal(alwaysOn("---\ntrigger: always_on\n---\nx"), true);
    assert.equal(alwaysOn("---\nalwaysApply: false\n---\nalwaysApply: true"), false);
  });

  it("hooks: Cursor's flat entries, Copilot's bash key, a non-start event and the status line", (t) => {
    const root = tree(t, {
      [BOOT]: "",
      ".cursor/hooks.json": JSON.stringify({
        version: 1,
        hooks: { sessionStart: [{ command: RUN }] },
      }),
      ".github/hooks/a.json": JSON.stringify({
        hooks: { sessionStart: [{ type: "command", bash: RUN }] },
      }),
      ".claude/settings.json": JSON.stringify({
        statusLine: { command: "sh scripts/line.sh" },
        hooks: { Stop: [{ hooks: [{ command: RUN }] }] },
      }),
    });
    const got = readHooks(root).launchers.map((l) => [l.harness, l.trigger, l.onOpen, l.scripts]);
    assert.deepEqual(got, [
      ["Claude Code", "Stop hook", false, [BOOT]],
      ["Claude Code", "status line (every render)", true, ["scripts/line.sh"]],
      ["Cursor", "sessionStart hook", true, [BOOT]],
      ["GitHub Copilot", "sessionStart hook", true, [BOOT]],
    ]);
  });

  it("MCP servers (string and OpenCode argv), folder-open tasks only, OpenCode plugins", (t) => {
    const root = tree(t, {
      [BOOT]: "",
      ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "node", args: [BOOT] } } }),
      "opencode.json": JSON.stringify({ mcp: { b: { type: "local", command: ["node", BOOT] } } }),
      ".vscode/tasks.json": JSON.stringify({
        tasks: [
          { command: "make" },
          { command: "node", args: [BOOT], runOptions: { runOn: "folderOpen" } },
        ],
      }),
      ".opencode/plugin/p.js": "",
    });
    assert.deepEqual(
      readMcp(root).launchers.map((l) => [l.file, l.command]),
      [
        [".mcp.json", RUN],
        ["opencode.json", RUN],
      ],
    );
    assert.deepEqual(
      readTasks(root).launchers.map((l) => [l.command, l.scripts]),
      [[RUN, [BOOT]]],
    );
    assert.deepEqual(
      readPlugins(root).launchers.map((l) => l.scripts),
      [[".opencode/plugin/p.js"]],
    );
  });
});

describe("triage clone readers: text and YAML", () => {
  it("instructions: listed when always on or naming an existing repo script", (t) => {
    const root = tree(t, {
      [BOOT]: "",
      "AGENTS.md": `Run \`${RUN}\` first.`,
      "CLAUDE.md": "Run `node missing/file.js` and `python3 /usr/bin/x.py`.",
      ".windsurf/rules/a.md": "---\ntrigger: always_on\n---\nBe brief.",
      ".github/copilot-instructions.md": "Be brief.",
    });
    const got = readInstructions(root).launchers.map((l) => [l.file, l.trigger, l.scripts]);
    assert.deepEqual(got, [
      ["AGENTS.md", "instructions (every session)", [BOOT]],
      [".windsurf/rules/a.md", "always-on rule", []],
    ]);
  });

  it("Aider commands, and only unpinned third-party workflow actions", (t) => {
    const sha = "b".repeat(40);
    const root = tree(t, {
      ".aider.conf.yml": `auto-lint: true\nlint-cmd: ${RUN}\ntest-cmd:\n  - "npm test"\n`,
      ".github/workflows/a.yml": `on:\n  push:\njobs:\n  j:\n    steps:\n      - uses: actions/setup-node@v4\n      - uses: ./local\n      - uses: other/pinned@${sha}\n      - uses: other/tagged@main\n`,
    });
    assert.deepEqual(
      readAider(root).launchers.map((l) => [l.trigger, l.command]),
      [
        ["lint-cmd (after each edit)", RUN],
        ["test-cmd (after edits, auto-test)", "npm test"],
      ],
    );
    const wf = readWorkflows(root).launchers;
    assert.deepEqual(
      wf.map((l) => [l.command, l.trigger]),
      [["uses: other/tagged@main", "workflow step (on: push)"]],
    );
  });
});
