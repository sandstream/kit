/** `[agent]` and `[agent_config]` schemas (kit-research `anthropic-fde-agents-playbook-vs-kit`). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { AgentConfigSchema, AgentSectionSchema } from "./config-agent-schema.js";

describe("agent config schemas", () => {
  it("accepts a named owner and rejects a blank or non-string one", () => {
    assert.equal(AgentSectionSchema.parse({ owner: "@acme/platform" })?.owner, "@acme/platform");
    assert.equal(AgentSectionSchema.parse(undefined), undefined);
    assert.equal(AgentSectionSchema.safeParse({ owner: "  " }).success, false);
    assert.equal(AgentSectionSchema.safeParse({ owner: 42 }).success, false);
  });

  it("keeps [agent_config] user_rules as it was", () => {
    assert.equal(AgentConfigSchema.safeParse({ user_rules: { max_lines: 0 } }).success, false);
    assert.ok(AgentConfigSchema.safeParse({ user_rules: { enabled: true, source: "x" } }).success);
  });
});
