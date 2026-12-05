/**
 * An unrecognised payload from a gate hook is an audited deny, not an allow (kit-research
 * open-items-2026-11-25 #6, decision sweep 2026-12-04 item 1.5). One fixture per harness kit wires
 * `gate-bash` for: a shell call it reads, the no-command events the harness legitimately sends
 * (allowed), and the same shell call with its command missing (denied). Shapes come from the
 * installers' comments and the existing fixtures (agent-gate-contracts.test.ts,
 * install-gate-payload.test.ts, skill-shell-gate.test.ts, agent-gate-installers.test.ts).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { extractCommandsFromHookPayload, unreadableCommandReason } from "./install-gate-payload.js";
import { emptyPayloadReason } from "./install-gate-payload-shape.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

interface Harness {
  name: string;
  shell: (command: unknown) => unknown;
  /** Events this harness sends to gate-bash that carry no shell command, and are allowed. */
  noCommand: unknown[];
}

const strip = (command: unknown) => (command === undefined ? {} : { command });

const HARNESSES: Harness[] = [
  {
    name: "Claude Code",
    shell: (c) => ({
      session_id: "s",
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: strip(c),
    }),
    noCommand: [
      { hook_event_name: "PreToolUse", tool_name: "mcp__t3__list_threads", tool_input: {} },
      { hook_event_name: "PreToolUse", tool_name: "Read", tool_input: {} },
    ],
  },
  {
    name: "Claude Code PowerShell",
    shell: (c) => ({
      hook_event_name: "PreToolUse",
      tool_name: "PowerShell",
      tool_input: strip(c),
    }),
    noCommand: [],
  },
  {
    name: "Claude Code skill shell",
    shell: (c) => ({
      hook_event_name: "PreSkillShellCommand",
      tool_name: "Bash",
      tool_input: strip(c),
    }),
    noCommand: [],
  },
  {
    name: "Codex",
    shell: (c) => ({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: strip(c) }),
    noCommand: [],
  },
  {
    name: "Amazon Q",
    shell: (c) => ({
      hook_event_name: "preToolUse",
      tool_name: "execute_bash",
      tool_input: strip(c),
    }),
    noCommand: [],
  },
  {
    name: "Kiro",
    shell: (c) => ({ hook_event_name: "preToolUse", tool_name: "shell", tool_input: strip(c) }),
    noCommand: [],
  },
  {
    name: "Factory Droid",
    shell: (c) => ({ hook_event_name: "PreToolUse", tool_name: "Execute", tool_input: strip(c) }),
    noCommand: [],
  },
  {
    name: "Augment",
    shell: (c) => ({
      hook_event_name: "PreToolUse",
      tool_name: "launch-process",
      tool_input: strip(c),
    }),
    noCommand: [],
  },
  {
    name: "Gemini CLI",
    shell: (c) => ({
      hook_event_name: "BeforeTool",
      tool_name: "run_shell_command",
      tool_input: strip(c),
    }),
    // matcher "" runs the gate for every tool
    noCommand: [
      { hook_event_name: "BeforeTool", tool_name: "read_file", tool_input: { path: "a" } },
    ],
  },
  {
    name: "Antigravity",
    shell: (c) => ({
      toolCall: { name: "run_command", args: c === undefined ? {} : { CommandLine: c } },
    }),
    noCommand: [],
  },
  {
    name: "Cursor",
    shell: (c) => ({ hook_event_name: "beforeShellExecution", cwd: "/w", ...strip(c) }),
    noCommand: [],
  },
  {
    name: "OpenCode",
    shell: (c) => ({ tool_input: strip(c) }),
    noCommand: [],
  },
  {
    name: "Cline",
    shell: (c) => ({
      preToolUse: {
        toolName: "run_commands",
        parameters: c === undefined ? {} : { commands: JSON.stringify([c]) },
      },
    }),
    noCommand: [{ preToolUse: { toolName: "read_file", parameters: { path: "a" } } }],
  },
  {
    name: "Copilot CLI",
    shell: (c) => ({ toolName: "bash", toolArgs: JSON.stringify(strip(c)) }),
    noCommand: [{ toolName: "view", toolArgs: "{}" }],
  },
];

describe("gate-bash payload shapes, one fixture per harness", () => {
  for (const h of HARNESSES) {
    it(`${h.name}: reads the shell call, allows its no-command events, denies a missing command`, () => {
      const call = h.shell("npm test");
      assert.deepEqual(extractCommandsFromHookPayload(call), ["npm test"], h.name);
      assert.equal(unreadableCommandReason(call), undefined, h.name);
      for (const event of h.noCommand) {
        assert.equal(unreadableCommandReason(event), undefined, JSON.stringify(event));
      }
      assert.ok(unreadableCommandReason(h.shell(undefined)), `${h.name}: missing command`);
      assert.ok(unreadableCommandReason(h.shell({ script: "npm i x" })), `${h.name}: object`);
    });
  }

  it("no harness sends an empty object: every fixture names a tool, an event or a command", () => {
    for (const h of HARNESSES) {
      for (const event of [h.shell("npm test"), h.shell(undefined), ...h.noCommand]) {
        assert.equal(emptyPayloadReason(event), undefined, `${h.name}: ${JSON.stringify(event)}`);
      }
    }
  });

  it("gate-bash denies an empty object; a no-tool event passes; a shape it does not know is denied", () => {
    assert.match(emptyPayloadReason({}) ?? "", /empty/);
    assert.equal(
      emptyPayloadReason({ session_id: "s", hook_event_name: "Notification" }),
      undefined,
    );
    for (const other of [null, [], "", "{}", 7]) {
      assert.equal(emptyPayloadReason(other), undefined, JSON.stringify(other));
    }
    assert.equal(
      unreadableCommandReason({ session_id: "s", hook_event_name: "Notification" }),
      undefined,
    );
    assert.equal(
      unreadableCommandReason({ tool_name: "Bash", tool_input: { command: "" } }),
      undefined,
    );
    for (const payload of [
      null,
      [],
      "npm i x",
      7,
      { cmd_line: "npm i x" },
      { input: { command: "x" } },
    ]) {
      assert.match(
        unreadableCommandReason(payload) ?? "",
        /payload|command/,
        JSON.stringify(payload),
      );
    }
  });
});

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

function runGate(input: string, t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "kit-payload-shape-"));
  t.after(() => rmTemp(dir));
  spawnSync("git", ["init", "-q", dir]);
  const run = spawnSync(process.execPath, [CLI, "gate-bash"], {
    cwd: dir,
    input,
    encoding: "utf-8",
    env: {
      ...process.env,
      HOME: join(dir, ".home"),
      KIT_AUDIT_ANCHOR: "0",
      KIT_NO_UPDATE_CHECK: "1",
    },
    timeout: 60_000,
  });
  const file = join(dir, ".kit-audit.jsonl");
  const rows = existsSync(file)
    ? readFileSync(file, "utf8").trim().split("\n").filter(Boolean)
    : [];
  return { run, rows: rows.map((l) => JSON.parse(l) as { operation: string; error: string }) };
}

describe("kit gate-bash on an unrecognised payload (subprocess)", () => {
  it("denies with exit 2, gives the reason, and writes one audit line", (t) => {
    for (const input of [
      '{"cmd_line":"npm i x"}',
      '{"tool_name":"Bash","tool_input":{}}',
      "not json",
    ]) {
      const { run, rows } = runGate(input, t);
      assert.equal(run.status, 2, `${input}: ${run.stderr}`);
      assert.match(run.stderr, /kit install-gate: .*(payload|command)/, input);
      assert.equal(rows.length, 1, input);
      assert.equal(rows[0]!.operation, "gate-bash");
      assert.match(rows[0]!.error, /payload|command/);
    }
  });

  it("denies an empty body and an empty object, with the reason and one audit line", (t) => {
    for (const input of ["", "{}", " {} "]) {
      const { run, rows } = runGate(input, t);
      assert.equal(run.status, 2, `${JSON.stringify(input)}: ${run.stderr}`);
      assert.match(run.stderr, /kit install-gate: the hook payload is empty/, input);
      assert.equal(rows.length, 1, input);
      assert.equal(rows[0]!.operation, "gate-bash");
    }
  });

  it("still allows an event that names no tool, and non-shell tools (Claude Code, Codex, Gemini CLI, Cline)", (t) => {
    for (const payload of [
      { session_id: "s", hook_event_name: "Notification" },
      { session_id: "s", hook_event_name: "PreToolUse", tool_name: "Read", tool_input: {} },
      {
        session_id: "s",
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "ls" },
      },
      { hook_event_name: "BeforeTool", tool_name: "read_file", tool_input: { path: "a" } },
      { preToolUse: { toolName: "read_file", parameters: { path: "a" } } },
    ]) {
      const { run } = runGate(JSON.stringify(payload), t);
      assert.equal(run.status, 0, `${JSON.stringify(payload)}: ${run.stderr}`);
    }
  });
});
