import assert from "node:assert/strict";
import { it } from "node:test";
import { grypeLegacyNpmLockLines } from "./scan-grype-npm-lines.js";

function key(name: string, version: string): string {
  return JSON.stringify([name, version]);
}

function legacyLock(dependencies: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify({ lockfileVersion: 1, dependencies }, null, 2));
}

it("finds uniquely versioned root and nested rows, including escaped package names and CRLF", () => {
  const bytes = Buffer.from(
    [
      "{",
      '  "lockfileVersion": 1,',
      '  "dependencies": {',
      '    "demo": {"version": "2.0.0"},',
      '    "parent": {',
      '      "version": "1.0.0",',
      '      "requires": {"demo": "1.0.0", "required-only": "1.0.0"},',
      '      "dependencies": {',
      '        "d\\u0065mo": {"version": "1.0.0"},',
      '        "neighbor": {"version": "1.0.0"}',
      "      }",
      "    }",
      "  }",
      "}",
    ].join("\r\n"),
  );
  assert.deepEqual(
    grypeLegacyNpmLockLines(bytes),
    new Map([
      [key("demo", "2.0.0"), 4],
      [key("parent", "1.0.0"), 5],
      [key("demo", "1.0.0"), 9],
      [key("neighbor", "1.0.0"), 10],
    ]),
  );
});

it("does not restore a line after the same exact name and version appear three times", () => {
  const same = { version: "1.0.0" };
  const bytes = legacyLock({
    demo: same,
    left: { ...same, dependencies: { demo: same } },
    right: { ...same, dependencies: { demo: same } },
    other: { version: "2.0.0", dependencies: { demo: { version: "2.0.0" } } },
  });
  const lines = grypeLegacyNpmLockLines(bytes);
  assert.ok(lines);
  assert.equal(lines.has(key("demo", "1.0.0")), false);
  assert.equal(typeof lines.get(key("demo", "2.0.0")), "number");
});

it("uses the resolved scoped alias and withholds a colliding installed slot name", () => {
  const bytes = legacyLock({
    alternate: { version: "1.0.0" },
    parent: {
      version: "1.0.0",
      dependencies: { alternate: { version: "npm:@vendor/actual@1.0.0" } },
    },
  });
  const lines = grypeLegacyNpmLockLines(bytes);
  assert.ok(lines);
  assert.equal(lines.has(key("alternate", "1.0.0")), false);
  assert.equal(lines.get(key("@vendor/actual", "1.0.0")), 10);
  assert.equal(lines.has(key("@vendor/actual", "npm:@vendor/actual@1.0.0")), false);
});

it("omits unsupported identities and keeps the lines of other packages", () => {
  for (const sibling of [
    { version: "npm:@vendor/other@" },
    { version: "^1.0.0" },
    { version: "1.0.0", from: "different@1.0.0" },
    { version: "1.0.0", resolved: "https://example.invalid/unidentified.tgz" },
    { version: "1.0.0", name: "different" },
  ]) {
    const bytes = legacyLock({ demo: { version: "1.0.0" }, sibling });
    assert.deepEqual(grypeLegacyNpmLockLines(bytes), new Map([[key("demo", "1.0.0"), 4]]));
  }
});

it("withholds an exact version when another declaration has an unverified origin", () => {
  const bytes = legacyLock({
    demo: { version: "1.0.0" },
    parent: {
      version: "1.0.0",
      dependencies: { demo: { version: "1.0.0", resolved: "file:other.tgz" } },
    },
  });
  assert.deepEqual(grypeLegacyNpmLockLines(bytes), new Map([[key("parent", "1.0.0"), 7]]));
});

it("rejects malformed dependency branches", () => {
  for (const sibling of [{ version: "1.0.0", dependencies: [] }, null]) {
    const bytes = legacyLock({ demo: { version: "1.0.0" }, sibling });
    assert.equal(grypeLegacyNpmLockLines(bytes), undefined);
  }
});

it("rejects duplicate decoded keys, Go case-fold aliases and invalid UTF-8", () => {
  const invalid = [
    '{"lockfileVersion":1,"lockfileversion":3,"dependencies":{}}',
    '{"lockfileVersion":1,"dependencies":{},"dependencie\\u017f":{}}',
    '{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","Version":"2.0.0"}}}',
    '{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","Dependencie\\u017f":{}}}}',
    '{"lockfileVersion":1,"dependencies":{},"dependenc\\u0069es":{}}',
    '{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"},"\\u0061":{"version":"2.0.0"}}}',
    '{"lockfileVersion":3,"packages":{"":{}}}',
  ];
  for (const input of invalid) {
    assert.equal(grypeLegacyNpmLockLines(Buffer.from(input)), undefined);
  }
  assert.equal(grypeLegacyNpmLockLines(Buffer.from([0xff, 0xfe, 0x00])), undefined);
});

function nestedLock(depth: number): Buffer {
  let dependencies: Record<string, unknown> = {};
  for (let index = depth; index > 0; index--) {
    dependencies = { [`pkg-${index}`]: { version: "1.0.0", dependencies } };
  }
  return legacyLock(dependencies);
}

it("bounds the lockfile byte size and nested package depth", () => {
  assert.equal(grypeLegacyNpmLockLines(Buffer.alloc(8 * 1024 * 1024 + 1)), undefined);
  assert.equal(
    typeof grypeLegacyNpmLockLines(nestedLock(63))?.get(key("pkg-63", "1.0.0")),
    "number",
  );
  assert.equal(grypeLegacyNpmLockLines(nestedLock(64)), undefined);
});
