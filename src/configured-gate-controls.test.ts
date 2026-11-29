import assert from "node:assert/strict";
import { it } from "node:test";
import { runBoundGateControls } from "./configured-gate-controls.js";
import type { GateIdentityFacts } from "./gate-identity.js";

const launch = {
  nodePath: "/fixture/node",
  cliPath: "/fixture/kit.js",
  pathPrefix: "/fixture/bin",
};
const launches = { "gate-bash": launch, "gate-env": launch };
const matched: GateIdentityFacts = {
  notKit: [],
  otherVersions: [],
  proofBinding: "matched",
  proofWitness: "fixture-witness",
  proofLaunches: launches,
};

it("uses the observed launches and verifies the same evidence after running", (t) => {
  const read = t.mock.fn(() => matched);
  const run = t.mock.fn(() => "controls");
  const observed = runBoundGateControls("/fixture", { read, run, canRun: true });

  assert.deepEqual(observed, { proof: "controls", identity: matched });
  assert.deepEqual(run.mock.calls[0]?.arguments, ["/fixture", launches]);
  assert.equal(read.mock.callCount(), 2);
});

it("keeps the raw outcome when a matching launch changes during the run", () => {
  let witness = matched.proofWitness;
  const observed = runBoundGateControls("/fixture", {
    read: () => ({ ...matched, proofWitness: witness }),
    run: (_root, received) => {
      assert.equal(received, launches);
      witness = "changed";
      return "controls";
    },
    canRun: true,
  });

  assert.equal(observed.proof, "controls");
  assert.equal(observed.identity?.proofBinding, "unverified");
  assert.equal(observed.identity?.proofLaunches, undefined);
});

it("requires a witnessed launch before the controls could have used it", (t) => {
  let snapshot: GateIdentityFacts = { ...matched, proofWitness: undefined };
  const run = t.mock.fn(() => {
    snapshot = matched;
    return "controls";
  });
  const observed = runBoundGateControls("/fixture", { read: () => snapshot, run, canRun: true });

  assert.deepEqual(run.mock.calls[0]?.arguments, ["/fixture", undefined]);
  assert.equal(observed.proof, "controls");
  assert.equal(observed.identity?.proofBinding, "unverified");
});
