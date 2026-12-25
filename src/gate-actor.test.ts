import { it } from "node:test";
import assert from "node:assert/strict";
import { gateActor } from "./gate-actor.js";

it("takes only non-empty, bounded text from a hook payload", () => {
  const actor = gateActor({ session_id: "s", agent_id: "", agent_type: 4 });
  assert.deepEqual(actor, { session_id: "s" });
  assert.equal(gateActor({ agent_type: "x".repeat(900) }).agent_type?.length, 200);
  assert.deepEqual(gateActor(null), {});
});
