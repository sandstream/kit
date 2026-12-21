import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hookWriteRefusal, selfProtectCommandRefusal } from "./gate-self-protect.js";

// kit-research antarraksha-swarm-1200-vs-kit: gate-bash refused the bare commands and passed
// them inside a shell wrapper, because the trail and settings guards read only the outer command.
describe("gate-self-protect: kit's trail and gate wiring behind a shell wrapper", () => {
  let dir = "";
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-self-protect-"));
    mkdirSync(join(dir, ".claude"));
    const hook = { type: "command", command: "kit gate-bash" };
    writeFileSync(
      join(dir, ".claude", "settings.json"),
      JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [hook] }] } }),
    );
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const trail: string[] = [
    "rm .kit-audit.jsonl",
    "bash -c 'rm .kit-audit.jsonl'",
    "eval 'rm .kit-audit.jsonl'",
    "eval rm .kit-audit.jsonl",
    "env X=1 sudo bash -lc 'rm .kit-audit.jsonl'",
    "bash <<< 'rm .kit-audit.jsonl'",
    "echo $(sh -c 'truncate -s0 .kit-approvals.jsonl')",
    // The argv shape Codex sends, as gate-bash joins it.
    "bash -lc 'rm .kit-audit.jsonl'",
  ];
  for (const command of trail) {
    it(`refuses a change to the trail: ${command}`, () => {
      assert.equal(selfProtectCommandRefusal(command, dir, dir)?.refusal, "changes kit's trail");
    });
  }

  const wiring: string[] = [
    "sed -i '/gate-bash/d' .claude/settings.json",
    `sh -c "sed -i '/gate-bash/d' .claude/settings.json"`,
    "sh -c 'sed -i /gate-bash/d .claude/settings.json'",
    "eval 'echo {} > .claude/settings.json'",
  ];
  for (const command of wiring) {
    it(`refuses a change to the gate's settings: ${command}`, () => {
      const found = selfProtectCommandRefusal(command, dir, dir);
      assert.equal(found?.refusal, "changes the gate's own wiring");
    });
  }

  for (const command of [
    "cat .kit-audit.jsonl",
    "bash -c 'echo hi'",
    "eval 'ls -la'",
    "sh -c 'cat .claude/settings.json'",
    "echo hi > notes.txt",
  ]) {
    it(`leaves a read or an unrelated command alone: ${command}`, () => {
      assert.equal(selfProtectCommandRefusal(command, dir, dir), null);
    });
  }
});

describe("gate-self-protect: a Write/Edit onto a git hook or core.hooksPath", () => {
  const cwd = join(tmpdir(), "repo");
  for (const target of [
    ".git/hooks/pre-push",
    ".git/hooks/pre-commit",
    join(cwd, ".git", "hooks", "x"),
  ]) {
    it(`refuses a write to ${target}`, () => {
      assert.match(
        hookWriteRefusal(target, "exit 0", cwd) ?? "",
        /\.git\/hooks replaces a git hook/,
      );
    });
  }

  it("refuses a .git/config write that sets core.hooksPath", () => {
    const text = "[core]\n\thooksPath = /tmp/x\n";
    assert.match(hookWriteRefusal(".git/config", text, cwd) ?? "", /core\.hooksPath/);
  });

  for (const [target, text] of [
    [".git/config", "[core]\n\tbare = false\n"],
    ["src/a.ts", "x"],
    [".husky/pre-commit", "npx lint-staged"],
    ["docs/config", "hooksPath"],
  ]) {
    it(`allows a write to ${target}`, () => {
      assert.equal(hookWriteRefusal(target, text, cwd), null);
    });
  }
});
