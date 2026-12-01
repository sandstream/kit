import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { skippedCommitBannerApplies } from "./skip-banner-scope.js";

describe("skippedCommitBannerApplies", () => {
  it("stays quiet in the commands an agent harness runs from its hooks", () => {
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
      assert.equal(skippedCommitBannerApplies(args), false, args.join(" "));
    }
  });

  it("still prints for commands a person or agent runs", () => {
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
      assert.equal(skippedCommitBannerApplies(args), true, args.join(" "));
    }
  });
});
