import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  commandsNamedIn,
  computeCommands,
  kitCalls,
  shellCommandOf,
  type CallRow,
} from "./commands.js";

const known = new Set(["check", "triage", "fix", "gate-bash"]);
const bash = (command: string, sessionId = "s1"): CallRow => ({
  sessionId,
  harness: "claude-code",
  tool: "Bash",
  input: JSON.stringify({ command }),
  cwd: null,
});

describe("kitCalls", () => {
  const cases: [string, string[]][] = [
    ["kit check", ["check"]],
    ["cd app && kit check --category security; kit fix", ["check", "fix"]],
    ["KIT_X=1 timeout 60 npx -y sandstream-kit@7.15.0 triage npm left-pad", ["triage"]],
    ["/opt/node/bin/kit --read-only check | tail -3", ["check"]],
    ["if kit check; then echo ok; fi", ["check"]],
    ["bash -lc 'kit check && kit fix'", ["check", "fix"]],
    ['echo "$(kit check --json)"', ["check"]],
    ['echo "$(echo $(kit check))"', ["check"]],
    ["kit --help", [""]],
    // Text that names kit is not a call.
    ['grep -rn "kit check" docs', []],
    ["git commit -m 'run kit check first'", []],
    ["cat > notes.md <<'EOF'\nkit check\nEOF", []],
    ["printf 'one'\"'\"'s `kit check`; $(kit fix)'; echo \"it's $(kit triage)\" 'x'", ["triage"]],
    ["cd kit && ls", []],
  ];
  for (const [command, want] of cases) {
    it(`reads ${JSON.stringify(command)}`, () => assert.deepEqual(kitCalls(command), want));
  }
});

describe("shellCommandOf", () => {
  it("reads the input shapes of Claude Code and Codex", () => {
    assert.equal(shellCommandOf("Bash", '{"command":"kit check"}'), "kit check");
    assert.equal(shellCommandOf("exec_command", '{"cmd":"kit check"}'), "kit check");
    assert.equal(shellCommandOf("shell", '{"command":["bash","-lc","kit check"]}'), "kit check");
    assert.equal(shellCommandOf("shell", '{"command":["kit","check"]}'), "kit check");
  });
  it("tells another tool from a shell call it cannot read", () => {
    assert.equal(shellCommandOf("Read", '{"file_path":"kit check"}'), null);
    assert.equal(shellCommandOf("exec", "tools.exec_command({cmd:'kit check'})"), undefined);
    assert.equal(shellCommandOf("Bash", "not json"), undefined);
  });
});

describe("computeCommands", () => {
  it("counts per harness, and never shows zero for a harness whose calls are not stored", () => {
    const report = computeCommands(
      [
        bash("kit check"),
        bash("kit check; kit triage npm x"),
        bash("ls", "s2"),
        bash("kit chekc; kit --version"),
        { ...bash("x"), harness: "codex", tool: "exec", input: "code" },
        { ...bash("kit check"), harness: "antigravity", tool: "", input: null },
      ],
      known,
    );
    assert.deepEqual(report["claude-code"], {
      sessions: 2,
      captured: true,
      shellCalls: 4,
      unreadCalls: 0,
      notACommand: 1,
      sessionsWithKit: 1,
      commands: { check: 2, "(no command)": 1, triage: 1 },
    });
    assert.equal(report.codex?.unreadCalls, 1);
    assert.equal(report.antigravity?.captured, false);
  });
});

it("commandsNamedIn takes the kit commands an instruction file names in backticks", () => {
  const text = "Run `kit check`, on fail `kit fix`. kit triage is prose. See `kit nothing`.";
  assert.deepEqual(commandsNamedIn(text, known), ["check", "fix"]);
});
