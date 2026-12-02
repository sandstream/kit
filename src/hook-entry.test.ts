import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isAgentHookEntry } from "./hook-entry.js";

describe("isAgentHookEntry", () => {
  it("names the commands an agent harness runs from its hooks", () => {
    for (const args of [
      ["gate-bash"],
      ["gate-fs", "--json"],
      ["gate-egress"],
      ["guard-observe", "--", "npm", "test"],
      ["statusline", "--json"],
      ["hooks", "context"],
      ["hooks", "gates"],
      ["memory", "hook", "user-prompt-submit"],
      ["memory", "hook", "session-start"],
    ]) {
      assert.equal(isAgentHookEntry(args), true, args.join(" "));
    }
  });

  it("leaves out commands a person or agent runs", () => {
    for (const args of [
      [],
      ["check"],
      ["status"],
      ["hooks", "install"],
      ["hooks"],
      ["memory", "search", "x"],
      ["memory"],
      ["gatekeeper"],
    ]) {
      assert.equal(isAgentHookEntry(args), false, args.join(" "));
    }
  });
});
