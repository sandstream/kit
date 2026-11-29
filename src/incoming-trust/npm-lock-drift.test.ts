import assert from "node:assert/strict";
import { it } from "node:test";
import { compareNpmLockDrift, type NpmLockDriftIntent } from "./npm-lock-drift.js";
import { inspectNpmLock } from "./npm-lock.js";
import { fixture, input, integrity } from "./npm-lock.test-support.js";

type Fixture = ReturnType<typeof fixture>;
const direct = { kind: "direct", owner: "", name: "alpha" } as const;
const override = { kind: "root-override", name: "alpha" } as const;

function archive(name: string, version: string, fields: Record<string, unknown> = {}) {
  return {
    version,
    integrity,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    ...fields,
  };
}

function declare(f: Fixture, name: string, spec: string): void {
  Object.assign(f.manifest.dependencies, { [name]: spec });
  f.lock.packages[""].dependencies = f.manifest.dependencies;
}

function observed(before: Fixture, after: Fixture, intent: NpmLockDriftIntent = direct) {
  const inventories = [before, after].map((f) => inspectNpmLock(input(f)));
  for (const inventory of inventories)
    assert.equal(inventory.completeness.status, "complete", JSON.stringify(inventory.issues));
  const result = compareNpmLockDrift(inventories[0], inventories[1], intent);
  assert.equal(result.status, "observed", JSON.stringify(result));
  return result.changes;
}

it("keeps an identical lock graph and binds a changed direct declaration to its physical slot", () => {
  const before = fixture();
  assert.deepEqual(observed(before, before), []);
  const after = fixture();
  declare(after, "alpha", "2.0.0");
  after.lock.packages["node_modules/alpha"] = archive("alpha", "2.0.0");
  assert.deepEqual(observed(before, after), [
    {
      item: "edge",
      path: "",
      name: "alpha",
      section: "dependencies",
      beforeTarget: "node_modules/alpha",
      afterTarget: "node_modules/alpha",
      change: "changed",
      scope: "target",
    },
    {
      item: "slot",
      path: "node_modules/alpha",
      change: "changed",
      scope: "target",
      fields: ["version", "source"],
    },
  ]);
});

it("combines changed metadata and modeled fields in one slot row", () => {
  const before = fixture();
  const after = fixture();
  after.lock.packages["node_modules/alpha"] = archive("alpha", "2.0.0", { os: ["linux"] });
  const left = inspectNpmLock(input(before));
  const right = inspectNpmLock(input(after));
  const evidence = (slotDigest: string) => {
    const packageRecords = new Map([
      ["", "a".repeat(64)],
      ["node_modules/alpha", slotDigest],
    ]);
    return { packageRecords, packageMetadata: packageRecords, legacyDependencies: null };
  };
  const oldRecords = evidence("b".repeat(64));
  const newRecords = evidence("c".repeat(64));
  assert.deepEqual(
    compareNpmLockDrift(left, right, direct, { before: oldRecords, after: newRecords }),
    {
      status: "observed",
      changes: [
        {
          item: "slot",
          path: "node_modules/alpha",
          change: "changed",
          scope: "target",
          fields: ["version", "source", "metadata"],
        },
      ],
    },
  );
  newRecords.packageMetadata.delete("node_modules/alpha");
  assert.deepEqual(
    compareNpmLockDrift(left, right, direct, { before: oldRecords, after: newRecords }),
    {
      status: "unavailable",
      reason: "unverified-package-records",
    },
  );
});

it("accounts for old and new descendants and an edge whose target moved", () => {
  const before = fixture();
  const after = fixture();
  before.lock.packages["node_modules/alpha"].dependencies = { beta: "1.0.0" };
  before.lock.packages["node_modules/beta"] = archive("beta", "1.0.0");
  after.lock.packages["node_modules/alpha"] = archive("alpha", "2.0.0", {
    dependencies: { beta: "1.0.0" },
  });
  after.lock.packages["node_modules/alpha/node_modules/beta"] = archive("beta", "1.0.0");
  const changes = observed(before, after, override);
  assert.deepEqual(
    changes.map(({ item, path, change, scope }) => [item, path, change, scope]),
    [
      ["slot", "node_modules/alpha", "changed", "target"],
      ["edge", "node_modules/alpha", "changed", "target"],
      ["slot", "node_modules/alpha/node_modules/beta", "added", "transitive"],
      ["slot", "node_modules/beta", "removed", "transitive"],
    ],
  );
  assert.deepEqual(changes[1], {
    item: "edge",
    path: "node_modules/alpha",
    name: "beta",
    section: "dependencies",
    change: "changed",
    scope: "target",
    beforeTarget: "node_modules/beta",
    afterTarget: "node_modules/alpha/node_modules/beta",
  });
});

it("shows 44 unrelated added slots beside a named override", () => {
  const before = fixture();
  const after = fixture();
  for (const f of [before, after]) {
    const dependencies = { consumer: "1.0.0", sibling: "1.0.0" };
    Object.assign(f.manifest, { dependencies });
    f.lock.packages[""].dependencies = dependencies;
    f.lock.packages["node_modules/consumer"] = archive("consumer", "1.0.0", {
      dependencies: { alpha: "^1.0.0" },
    });
    f.lock.packages["node_modules/sibling"] = archive("sibling", "1.0.0");
  }
  Object.assign(before.manifest, { overrides: { alpha: "1.0.0" } });
  Object.assign(after.manifest, { overrides: { alpha: "2.0.0" } });
  after.lock.packages["node_modules/alpha"] = archive("alpha", "2.0.0");
  const dependencies = Object.fromEntries(
    Array.from({ length: 44 }, (_, index) => [`unrelated-${index + 1}`, "1.0.0"]),
  );
  after.lock.packages["node_modules/sibling"].dependencies = dependencies;
  for (const name of Object.keys(dependencies)) {
    after.lock.packages[`node_modules/${name}`] = archive(name, "1.0.0");
  }
  const slots = observed(before, after, override).filter(({ item }) => item === "slot");
  const unrelated = slots.filter(({ scope }) => scope === "unrelated");
  assert.equal(unrelated.length, 44);
  assert.ok(
    unrelated.every(
      ({ path, change }) => path.startsWith("node_modules/unrelated-") && change === "added",
    ),
  );
  assert.equal(slots.filter(({ scope }) => scope === "target").length, 1);
});

function linkedWorkspace(f: Fixture): void {
  declare(f, "local", "*");
  Object.assign(f.manifest, { workspaces: ["packages/*"] });
  f.lock.packages[""].workspaces = ["packages/*"];
  f.lock.packages["node_modules/local"] = { link: true, resolved: "packages/local" };
  f.lock.packages["packages/local"] = {
    name: "local",
    version: "1.0.0",
    dependencies: { alpha: "^1.0.0" },
  };
}

it("reports a slot shared with an unchanged workspace and keeps artifact evidence differences", () => {
  const before = fixture();
  const after = fixture();
  linkedWorkspace(before);
  linkedWorkspace(after);
  after.lock.packages["node_modules/alpha"] = archive("alpha", "1.0.0", {
    resolved: "https://example.test/alpha-1.0.0.tgz",
    integrity: `sha512-${Buffer.alloc(64, 2).toString("base64")}`,
    optional: true,
    hasInstallScript: true,
  });
  assert.deepEqual(observed(before, after), [
    {
      item: "slot",
      path: "node_modules/alpha",
      change: "changed",
      scope: "shared",
      fields: ["source", "integrity", "flags"],
    },
  ]);
});

it("selects more than one resolved occurrence of a named root override", () => {
  const before = fixture();
  const after = fixture();
  for (const f of [before, after]) {
    declare(f, "other", "1.0.0");
    f.lock.packages["node_modules/other"] = archive("other", "1.0.0", {
      dependencies: { alpha: "^1.0.0" },
    });
    f.lock.packages["node_modules/other/node_modules/alpha"] = archive("alpha", "1.0.0");
  }
  after.lock.packages["node_modules/alpha"] = archive("alpha", "2.0.0");
  after.lock.packages["node_modules/other/node_modules/alpha"] = archive("alpha", "2.0.0");
  assert.deepEqual(
    observed(before, after, override).map(({ path, scope }) => [path, scope]),
    [
      ["node_modules/alpha", "target"],
      ["node_modules/other/node_modules/alpha", "target"],
    ],
  );
});

it("returns unavailable for incomplete input or an intent which resolves nowhere", () => {
  const good = inspectNpmLock(input());
  const missing = fixture();
  delete missing.lock.packages["node_modules/alpha"];
  assert.deepEqual(compareNpmLockDrift(good, inspectNpmLock(input(missing)), direct), {
    status: "unavailable",
    reason: "incomplete-inventory",
  });
  assert.deepEqual(compareNpmLockDrift(good, good, { ...direct, name: "absent" }), {
    status: "unavailable",
    reason: "unresolved-intent",
  });
});

it("returns unavailable when the inventory cannot establish valid peer placement", () => {
  const f = fixture();
  f.lock.packages["node_modules/alpha"].peerDependencies = { peer: "^1.0.0" };
  f.lock.packages["node_modules/alpha/node_modules/peer"] = archive("peer", "1.0.0");
  const lock = inspectNpmLock(input(f));
  assert.equal(lock.completeness.status, "complete");
  assert.deepEqual(compareNpmLockDrift(lock, lock, direct), {
    status: "unavailable",
    reason: "unresolved-graph",
  });
});

it("does not guess how a named override interacts with a package alias", () => {
  const f = fixture();
  declare(f, "alpha", "npm:substitute@1.0.0");
  f.lock.packages["node_modules/alpha"] = archive("substitute", "1.0.0", { name: "substitute" });
  const lock = inspectNpmLock(input(f));
  assert.equal(lock.completeness.status, "complete");
  assert.deepEqual(compareNpmLockDrift(lock, lock, direct), { status: "observed", changes: [] });
  assert.deepEqual(compareNpmLockDrift(lock, lock, override), {
    status: "unavailable",
    reason: "unresolved-intent",
  });
});
