import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { sessionAccount } from "./audit-session.js";

describe("session account", () => {
  const row = (operation: string, metadata: Record<string, unknown>) => ({
    ...{ timestamp: "2026-01-01T00:00:00Z", environment: "dev", success: true },
    operation,
    metadata,
  });
  it("counts hosts once, questions, and refusals that name no session", () => {
    const passed = { session_id: "s", hosts: ["a.example"] };
    const account = sessionAccount([
      row("gate-fs", { phase: "pretooluse-deny" }),
      row("gate-passed", passed),
      row("gate-passed", passed),
      row("gate-ask", { session_id: "s" }),
      row("gate-bash", { phase: "pretooluse-deny", session_id: "kit-negative-control" }),
    ]);
    assert.equal(account.session, "s");
    assert.deepEqual(account.agents[0]?.hosts, ["a.example"]);
    assert.equal(account.agents[0]?.asked, 1);
    assert.equal(account.refusedWithoutSession, 1);
    assert.equal(sessionAccount([]).session, null);
  });
});
