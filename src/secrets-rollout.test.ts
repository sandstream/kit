import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { makeCase, planRollout, assessRollout } from "./secrets-rollout.js";
import type { PatchFinding } from "./patch-findings.js";

const key = {
  environment: "prod",
  name: "APP_CLIENT_SECRET",
  source: "vault",
  consumers: ["server:api", "ci:deploy"],
};
const finding: PatchFinding = {
  name: "lib",
  version: "2",
  ecosystem: "npm",
  risk: "review",
  advisory: "?",
};
const record = makeCase("project", [finding], [key]);
const plan = planRollout("1234", "unique", record, [{ ...key, consumers: ["cloud:worker"] }]);
function complete() {
  const data = structuredClone(plan.receipt);
  data.scopeReviewed = true;
  for (const k of data.keys) {
    k.sourceChanged = true;
    k.oldRejected = true;
    k.issuedTokensChecked = true;
    k.consumers.forEach((c) => (c.newAccepted = true));
  }
  return data;
}

describe("patch rotation review", () => {
  it("keeps historical servers and CI jobs when the config now names only a cloud worker", () => {
    assert.deepEqual(
      plan.receipt.keys[0].consumers.map((c) => c.id),
      ["ci:deploy", "cloud:worker", "server:api"],
    );
    assert.match(plan.issuerSteps.join(" "), /refresh tokens/);
    const data = complete();
    assert.deepEqual(assessRollout(plan, data).pending, []);
    for (const consumer of data.keys[0].consumers) {
      consumer.newAccepted = false;
      assert.ok(assessRollout(plan, data).pending.some((p) => p.endsWith(consumer.id)));
      consumer.newAccepted = true;
    }
  });
  it("keeps issuer checks separate from the source and from consumer tests", () => {
    for (const field of ["sourceChanged", "oldRejected", "issuedTokensChecked"] as const) {
      const data = complete();
      data.keys[0][field] = false;
      assert.equal(assessRollout(plan, data).pending.length, 1);
    }
    const empty = planRollout("1", "a", makeCase("p", [], []), []);
    assert.match(assessRollout(empty, empty.receipt).pending.join(), /Inventory/);
    const untracked = planRollout("1", "a", makeCase("p", [], [{ ...key, consumers: [] }]), []);
    assert.match(assessRollout(untracked, untracked.receipt).pending.join(), /declare consumers/);
  });
  it("rejects omissions, substituted consumers, replay and unexpected fields without echo", () => {
    const data = complete();
    const again = planRollout("1234", "fresh", record, [{ ...key, consumers: ["cloud:worker"] }]);
    assert.throws(() => assessRollout(again, data), /stale/);
    assert.throws(() => assessRollout(plan, { ...data, extra: "private" }), /Invalid or stale/);
    data.keys[0].consumers[1].id = "ci:deploy";
    assert.throws(() => assessRollout(plan, data), /stale/);
    assert.throws(() => assessRollout(plan, { ...data, keys: [] }), /stale/);
  });
  it("accepts a reviewed non-exposure only with known scope and treats executed malware conservatively", () => {
    const data = structuredClone(plan.receipt);
    data.scopeReviewed = true;
    data.exposure = "ruled-out";
    assert.ok(assessRollout(plan, data).pending.length);
    data.execution = "confirmed";
    assert.deepEqual(assessRollout(plan, data).pending, []);
    const malware = makeCase("p", [{ ...finding, risk: "malware" }], [key]);
    const urgent = planRollout("2", "b", malware, []);
    const report = {
      ...urgent.receipt,
      execution: data.execution,
      exposure: data.exposure,
      scopeReviewed: true,
    };
    assert.ok(assessRollout(urgent, report).pending.length);
    assert.deepEqual(assessRollout(urgent, { ...report, execution: "ruled-out" }).pending, []);
  });
});
