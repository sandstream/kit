import { it } from "node:test";
import assert from "node:assert/strict";
import { allowReply } from "./gate-notice.js";

it("puts a notice where each harness reads one, and never decides for the person", () => {
  const said = "kit install-gate: x";
  assert.deepEqual(allowReply("", "x"), {
    hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: said },
  });
  assert.deepEqual(allowReply("antigravity", "x"), { decision: "allow", reason: said });
  const cursor = { permission: "allow", agent_message: said, user_message: said };
  assert.deepEqual(allowReply("cursor", "x"), cursor);
  assert.deepEqual(allowReply("gemini", "x"), { systemMessage: said });
  for (const format of ["copilot", "cline"]) assert.equal(allowReply(format, "x"), null);
});

it("keeps the replies two harnesses need without a notice", () => {
  const replies = ["", "gemini", "antigravity", "cursor"].map((f) => allowReply(f, ""));
  assert.deepEqual(replies, [null, null, { decision: "allow" }, { permission: "allow" }]);
});
