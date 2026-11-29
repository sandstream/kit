import assert from "node:assert/strict";
import { it } from "node:test";
import { selectNpmLockDriftIntent, type NpmDriftManifests } from "./npm-lock-drift-intent.js";

function manifests(root: unknown, workspaces: Record<string, unknown> = {}): NpmDriftManifests {
  const files = new Map<string, Uint8Array>([["", Buffer.from(JSON.stringify(root))]]);
  for (const [path, json] of Object.entries(workspaces))
    files.set(path, Buffer.from(JSON.stringify(json)));
  return files;
}

it("infers one literal root override while allowing ordinary declaration order changes", () => {
  const old = manifests({
    dependencies: { alpha: "1.0.0", beta: "1.0.0" },
    overrides: { leaf: "1.0.0" },
  });
  const next = manifests({
    overrides: { leaf: "1.0.1" },
    dependencies: { beta: "1.0.0", alpha: "1.0.0" },
  });
  assert.deepEqual(selectNpmLockDriftIntent(old, next), {
    status: "selected",
    intent: { kind: "root-override", name: "leaf" },
    source: "manifest-change",
  });
});

it("binds a direct change to its workspace and groups a move between declaration sections", () => {
  const root = { workspaces: ["packages/app"] };
  const old = manifests(root, { "packages/app": { devDependencies: { target: "1.0.0" } } });
  const next = manifests(root, { "packages/app": { dependencies: { target: "1.1.0" } } });
  assert.deepEqual(selectNpmLockDriftIntent(old, next), {
    status: "selected",
    intent: { kind: "direct", owner: "packages/app", name: "target" },
    source: "manifest-change",
  });
});

it("requires an explicit owned target for a lock-only update", () => {
  const fixture = manifests({ dependencies: { target: "^1.0.0" } });
  const claimed = { kind: "direct", owner: "", name: "target" } as const;
  assert.deepEqual(selectNpmLockDriftIntent(fixture, fixture), {
    status: "unavailable",
    reason: "no-intent",
  });
  assert.deepEqual(selectNpmLockDriftIntent(fixture, fixture, claimed), {
    status: "selected",
    intent: claimed,
    source: "explicit",
  });
  assert.deepEqual(selectNpmLockDriftIntent(fixture, fixture, { ...claimed, owner: "elsewhere" }), {
    status: "unavailable",
    reason: "intent-mismatch",
  });
});

it("rejects conflicting declarations and an explicit intent for a different dependency", () => {
  const old = manifests({ dependencies: { target: "1.0.0", peer: "2.0.0" } });
  const next = manifests({ dependencies: { target: "1.0.1", peer: "2.1.0" } });
  assert.deepEqual(selectNpmLockDriftIntent(old, next), {
    status: "unavailable",
    reason: "ambiguous-intent",
  });
  const one = manifests({ dependencies: { target: "1.0.1", peer: "2.0.0" } });
  assert.deepEqual(
    selectNpmLockDriftIntent(old, one, { kind: "direct", owner: "", name: "peer" }),
    { status: "unavailable", reason: "intent-mismatch" },
  );
});

it("refuses structural drift, ambiguous JSON and compound override selectors", () => {
  const old = manifests({ dependencies: { target: "1.0.0" }, workspaces: [] });
  assert.deepEqual(selectNpmLockDriftIntent(old, manifests({ workspaces: ["apps/*"] })), {
    status: "unavailable",
    reason: "resolution-shape",
  });
  const compound = manifests({ overrides: { parent: { target: "1.0.1" } } });
  assert.deepEqual(selectNpmLockDriftIntent(old, compound), {
    status: "unavailable",
    reason: "unsupported-overrides",
  });
  const duplicate = new Map([
    ["", Buffer.from('{"dependencies":{},"dependencies":{"target":"1.0.1"}}')],
  ]);
  assert.deepEqual(selectNpmLockDriftIntent(old, duplicate), {
    status: "unavailable",
    reason: "invalid-manifest",
  });
});
