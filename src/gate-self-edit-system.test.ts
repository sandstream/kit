import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { gateSettingsWriteRefusal } from "./gate-self-edit.js";
import { systemSettingsWriteRefusal } from "./gate-self-edit-system.js";

// The shell commands are in contracts/gate-bypass-ledger.tsv (system-*).
describe("the agent settings for every session on the computer", () => {
  for (const path of [
    "/etc/claude-code/managed-settings.json",
    "/etc/codex/hooks.json",
    "/Library/Application Support/ClaudeCode/managed-settings.d/a.json",
    "C:\\Program Files\\ClaudeCode\\managed-settings.json",
  ])
    it(`refuses a write to ${path}`, () =>
      assert.match(systemSettingsWriteRefusal(path) ?? "", /a person changes them/));

  for (const path of ["/repo/image/etc/claude-code/managed-settings.json", "/etc/codex-tools/a"])
    it(`passes a write to ${path}`, () => assert.equal(systemSettingsWriteRefusal(path), null));

  it(
    "is refused where no kit gate is wired",
    { skip: process.platform === "win32" && "a POSIX path" },
    () => {
      const tool_input = { file_path: "/etc/claude-code/managed-settings.json", content: "{}" };
      assert.match(
        gateSettingsWriteRefusal({ tool_input }, "/repo", "/home/u", () => null) ?? "",
        /every session/,
      );
    },
  );
});
