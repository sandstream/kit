import assert from "node:assert/strict";
import { it } from "node:test";
import { osvNpmIdentityKey, readOsvNpmLockInventory } from "./scan-osv-npm-lock-inventory.js";

const key = (name: string, version: string) => JSON.stringify([name, version]);
const bytes = (value: unknown) => Buffer.from(JSON.stringify(value));

function modern(packages: Record<string, unknown>, lockfileVersion = 3) {
  return bytes({ lockfileVersion, packages: { "": {}, ...packages } });
}

function legacy(dependencies?: Record<string, unknown>) {
  return bytes({ lockfileVersion: 1, dependencies });
}

function unsupported(input: Buffer): void {
  const result = readOsvNpmLockInventory(input);
  assert.ok("status" in result);
  assert.equal(result.status, "unsupported");
}

function malformed(input: Buffer): void {
  const result = readOsvNpmLockInventory(input);
  assert.ok("status" in result);
  assert.equal(result.status, "malformed");
}

it("normalizes exact version identities without mistaking a range or invalid name for a tuple", () => {
  assert.equal(
    osvNpmIdentityKey("@scope/demo", "v1.2.3-beta.1+linux"),
    key("@scope/demo", "1.2.3-beta.1+linux"),
  );
  for (const [name, version] of [
    ["demo", "1.0"],
    ["demo", "^1.0.0"],
    ["demo", "npm:demo@1.0.0"],
    ["demo", "01.0.0"],
    ["demo", "1.0.0-01"],
    ["demo", ""],
    ["../demo", "1.0.0"],
    ["@scope/..", "1.0.0"],
    [null, "1.0.0"],
    ["demo", 1],
  ]) {
    assert.equal(osvNpmIdentityKey(name, version), undefined);
  }
});

it("requires each versioned nested legacy identity and follows exact npm aliases", () => {
  const result = readOsvNpmLockInventory(
    legacy({
      demo: { version: "v1.0.0" },
      parent: {
        version: "2.0.0",
        dependencies: {
          demo: { version: "1.0.0" },
          alias: {
            version: "npm:@scope/actual@3.0.0",
            resolved: "https://registry.npmjs.org/@scope/actual/-/actual-3.0.0.tgz",
          },
        },
      },
      second: { version: "2.0.0", dependencies: { demo: { version: "1.0.1" } } },
    }),
  );
  assert.deepEqual(result, {
    keys: new Set([
      key("demo", "1.0.0"),
      key("demo", "1.0.1"),
      key("parent", "2.0.0"),
      key("second", "2.0.0"),
      key("@scope/actual", "3.0.0"),
    ]),
  });
});

it("covers the modern package table, including alias targets and foreign optional packages", () => {
  for (const version of [2, 3]) {
    const input = modern(
      {
        "": { name: "app", version: "1.0.0" },
        "node_modules/demo": { version: "1.0.0" },
        "node_modules/parent": { version: "2.0.0" },
        "node_modules/parent/node_modules/demo": { version: "1.0.1" },
        "node_modules/alias": { name: "@scope/actual", version: "3.0.0" },
        "node_modules/parent/node_modules/@scope/actual": { version: "v3.0.0" },
        "node_modules/foreign": {
          version: "4.0.0",
          optional: true,
          os: ["linux"],
          cpu: ["s390x"],
          resolved: "https://registry.npmjs.org/foreign/-/foreign-4.0.0.tgz",
        },
      },
      version,
    );
    assert.deepEqual(readOsvNpmLockInventory(input), {
      keys: new Set([
        key("demo", "1.0.0"),
        key("demo", "1.0.1"),
        key("parent", "2.0.0"),
        key("@scope/actual", "3.0.0"),
        key("foreign", "4.0.0"),
      ]),
    });
  }
});

it("distinguishes declared workspace link placeholders from the versioned workspace and its packages", () => {
  assert.deepEqual(
    readOsvNpmLockInventory(
      modern({
        "": { workspaces: ["packages/*", "nested/other"] },
        "node_modules/@scope/web": { link: true, resolved: "packages/web" },
        "packages/web": { name: "@scope/web", version: "5.0.0", dependencies: { demo: "1.0.0" } },
        "packages/web/node_modules/demo": { version: "1.0.0" },
        "node_modules/other": { link: true, resolved: "nested/other" },
        "nested/other": { name: "other", version: "6.0.0" },
      }),
    ),
    {
      keys: new Set([key("@scope/web", "5.0.0"), key("other", "6.0.0"), key("demo", "1.0.0")]),
      workspaceLinks: new Set(["@scope/web", "other"]),
    },
  );

  for (const entries of [
    {
      "node_modules/web": { link: true, resolved: "packages/web" },
      "packages/web": { name: "web", version: "1.0.0" },
    },
    { "": { workspaces: ["packages/*"] }, "node_modules/web": { link: true, resolved: "../web" } },
    {
      "": { workspaces: ["packages/*"] },
      "node_modules/web": { link: true, resolved: "packages/missing" },
    },
    {
      "": { workspaces: ["packages/*"] },
      "packages/web": { name: "web", version: "1.0.0" },
    },
    {
      "": { workspaces: ["packages/*"] },
      "node_modules/web": { link: true, resolved: "packages/web" },
      "packages/web": { name: "alias-target", version: "1.0.0" },
    },
  ]) {
    unsupported(modern(entries));
  }
});

it("recognizes a genuinely empty lock and refuses contradictory or missing package tables", () => {
  for (const empty of [legacy(), legacy({}), modern({}), modern({}, 2)]) {
    assert.deepEqual(readOsvNpmLockInventory(empty), { keys: new Set() });
  }
  for (const invalid of [
    bytes({ lockfileVersion: 3 }),
    bytes({ lockfileVersion: 3, packages: {} }),
    bytes({ lockfileVersion: 1, packages: {}, dependencies: {} }),
    legacy({ demo: { version: "1.0.0", dependencies: [] } }),
    modern({ "": { dependencies: { omitted: "1.0.0" } } }),
  ]) {
    malformed(invalid);
  }
});

it("refuses a modern declared required dependency without a reachable installed slot", () => {
  for (const version of [2, 3]) {
    const entries = {
      "node_modules/outer": { version: "1.0.0" },
      "node_modules/outer/node_modules/dependent": {
        version: "1.0.0",
        dependencies: { child: "^2.0.0", missingOptional: "^3.0.0" },
        optionalDependencies: { missingOptional: "^3.0.0" },
      },
      "node_modules/sibling": { version: "1.0.0" },
      "node_modules/sibling/node_modules/child": { version: "2.0.0" },
    };
    malformed(modern(entries, version));
    for (const child of ["node_modules/child", "node_modules/outer/node_modules/child"]) {
      const complete = readOsvNpmLockInventory(
        modern({ ...entries, [child]: { version: "2.0.0" } }, version),
      );
      assert.ok("keys" in complete);
      assert.equal(complete.keys.has(key("child", "2.0.0")), true);
    }
    malformed(
      modern(
        {
          ...entries,
          "node_modules/child": { version: "2.0.0" },
          "node_modules/outer/node_modules/child": { name: "wrong", version: "2.0.0" },
        },
        version,
      ),
    );
  }
});

it("checks legacy requires against its nested and hoisted ancestor slots", () => {
  const requires = { alias: "npm:@scope/actual@^1.0.0", omitted: "2.0.0" };
  const alias = { version: "npm:@scope/actual@1.0.0" };
  const dependent = {
    version: "1.0.0",
    requires,
    optionalDependencies: { omitted: "2.0.0" },
  };
  malformed(legacy({ dependent, sibling: { version: "1.0.0", dependencies: { alias } } }));
  for (const dependencies of [
    { dependent, alias },
    { dependent: { ...dependent, dependencies: { alias } } },
    { outer: { version: "1.0.0", dependencies: { dependent, alias } } },
  ]) {
    const complete = readOsvNpmLockInventory(legacy(dependencies));
    assert.ok("keys" in complete);
    assert.equal(complete.keys.has(key("@scope/actual", "1.0.0")), true);
  }
  malformed(legacy({ dependent: { ...dependent, requires: { absent: ["1.0.0"] } } }));
});

it("rejects duplicate decoded keys, Go field aliases, invalid UTF-8 and bounded input", () => {
  for (const input of [
    '{"lockfileVersion":3,"LockfileVersion":1,"packages":{"":{}}}',
    '{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0","ver\\u017fion":"2.0.0"}}}',
    '{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0"},"node_modules/d\\u0065mo":{"version":"2.0.0"}}}',
    '{"lockfileVersion":1,"dependencies":{"demo":{"version":"1.0.0","Version":"2.0.0"}}}',
  ]) {
    malformed(Buffer.from(input));
  }
  malformed(Buffer.from([0xff, 0xfe]));
  malformed(Buffer.alloc(8 * 1024 * 1024 + 1));
});

it("refuses unproven sources, unsafe slot paths and malformed package identities", () => {
  for (const resolved of [
    "file:vendor/demo.tgz",
    "git+https://example.test/demo.git#0123456",
    "https://user@example.test/demo/-/demo-1.0.0.tgz",
    "https://example.test/other.tgz",
  ]) {
    const row = { version: "1.0.0", resolved, integrity: "sha512-present" };
    unsupported(modern({ "node_modules/demo": row }));
    unsupported(legacy({ demo: row }));
  }
  for (const path of [
    "../node_modules/demo",
    "node_modules/demo/subdir",
    "node_modules/demo\\child",
  ]) {
    unsupported(modern({ [path]: { version: "1.0.0" } }));
  }
  unsupported(modern({ "node_modules/demo": { version: "^1.0.0" } }));
  unsupported(bytes({ lockfileVersion: 4, packages: { "": {} } }));
});
