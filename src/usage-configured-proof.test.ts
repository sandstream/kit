import assert from "node:assert/strict";
import { it } from "node:test";
import type { GateIdentityFacts } from "./gate-identity.js";
import { proveConfiguredUsage } from "./usage-configured-proof.js";
import type { Control } from "./usage-prove.js";

const launch = { nodePath: "/fixture/node", cliPath: "/fixture/kit.js" };
const matched: GateIdentityFacts = {
  notKit: [],
  otherVersions: [],
  proofBinding: "matched",
  proofWitness: "present",
  proofLaunches: { "gate-bash": launch, "gate-env": launch },
};
const unwired: GateIdentityFacts = {
  notKit: [],
  otherVersions: [],
  proofBinding: "unwired",
  proofWitness: "absent",
};
const control: Control = {
  name: "fixture control",
  expected: "refused",
  observed: "refused",
  ok: true,
  verdict: "refused",
};

function deps(identity: GateIdentityFacts) {
  return {
    identity: () => identity,
    expectedWiring: () => false,
    canRun: () => true,
    prove: () => ({ ok: true, controls: [control] }),
  };
}

it("passes the configured proof when every raw control holds", (t) => {
  const injected = deps(matched);
  const prove = t.mock.fn(injected.prove);
  const proof = proveConfiguredUsage("/fixture", { deep: true }, { ...injected, prove });

  assert.deepEqual(proof, {
    ok: true,
    configuration: "matched",
    controlsHeld: true,
    controls: [control],
  });
  assert.deepEqual(prove.mock.calls[0]?.arguments, [
    "/fixture",
    { deep: true, launches: matched.proofLaunches },
  ]);
});

it("distinguishes confirmed unwired settings from missing expected wiring and failed reads", () => {
  const injected = deps(unwired);
  const absent = proveConfiguredUsage("/fixture", {}, injected);
  const lost = proveConfiguredUsage("/fixture", {}, { ...injected, expectedWiring: () => true });
  const unreadable = proveConfiguredUsage(
    "/fixture",
    {},
    {
      ...injected,
      identity: () => {
        throw new Error("settings unreadable");
      },
    },
  );
  assert.deepEqual(absent, {
    ok: false,
    configuration: "unwired",
    controlsHeld: true,
    controls: [control],
  });
  assert.deepEqual(lost, { ...absent, configuration: "unverified" });
  assert.deepEqual(unreadable, lost);
});

it("reports a raw control failure separately from a matching launch", () => {
  const failed: Control = { ...control, ok: false, verdict: "allowed" };
  const proof = proveConfiguredUsage(
    "/fixture",
    {},
    {
      ...deps(matched),
      prove: () => ({ ok: false, controls: [failed] }),
    },
  );
  assert.deepEqual(proof, {
    ok: false,
    configuration: "matched",
    controlsHeld: false,
    controls: [failed],
  });
});

it("inspects the wiring and leaves all controls unrun in read-only mode", (t) => {
  const injected = deps(matched);
  const prove = t.mock.fn(injected.prove);
  const proof = proveConfiguredUsage(
    "/fixture",
    { deep: true },
    {
      ...injected,
      prove,
      canRun: () => false,
    },
  );
  assert.equal(prove.mock.callCount(), 0);
  assert.deepEqual(proof, {
    ok: false,
    configuration: "matched",
    controlsHeld: null,
    controls: [],
    note: "read-only mode: the controls were not run",
  });
});
