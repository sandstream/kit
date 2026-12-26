import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { copiesOut } from "./gate-self-edit-copy.js";
import { gateSettingsCommandRefusal } from "./gate-self-edit.js";

const OUT = [
  "cp ~/.claude/settings.json /tmp/before.json",
  "cp -p .claude/settings.json /tmp/bk/ 2>/dev/null",
  'sudo cp "$HOME/.claude/settings.json" /tmp/before.json',
  "( cp .claude/settings.json /tmp/a )",
];
const IN = [
  "cp /tmp/a ~/.claude/settings.json",
  "cp x/.claude/settings.json ~/.claude",
  "cp x/.claude/settings.json /work/.claude/",
  "cp x/.claude/settings.json .",
  "cp x/.claude/settings.json /tmp/../work/y",
  "cp --parents .claude/settings.json /work",
  "cp -r x/.claude/settings.json /work",
  "cp -s ~/.claude/settings.json /tmp/a",
  "cp -t .claude x/.claude/settings.json /tmp/a",
  "cp .claude/settings.json $D",
  "cp .claude/settings.json /tmp/a & tee .claude/settings.json /tmp/b",
  "mv .claude/settings.json /tmp/a",
  "cp .claude/settings.json",
];

describe("copiesOut", () => {
  const home = mkdtempSync(join(tmpdir(), "kit-copy-out-"));
  after(() => rmSync(home, { recursive: true, force: true }));
  const hook = { type: "command", command: "kit gate-bash" };
  const wired = { hooks: { PreToolUse: [{ matcher: "Bash", hooks: [hook] }] } };
  mkdirSync(join(home, ".claude"));
  writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify(wired));
  const refusal = (command: string) => gateSettingsCommandRefusal(command, home, home);

  for (const command of OUT) it(`passes: ${command}`, () => assert.equal(refusal(command), null));
  for (const command of IN)
    it(`refuses: ${command}`, () => {
      const guarded = (path: string) => /\.claude\/settings\.json/.test(path);
      assert.equal(copiesOut(command, guarded), false);
      assert.notEqual(refusal(command), null);
    });
});
