import assert from "node:assert/strict";
import { it } from "node:test";
import { osvNpmLockLines } from "./scan-osv-npm-lock-lines.js";

function key(name: string, version: string): string {
  return JSON.stringify([name, version]);
}

function modernLock(packages: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...packages } }));
}

it("locates v2 and v3 packages, aliases and workspace names at their exact recorded versions", () => {
  for (const version of [2, 3]) {
    const bytes = Buffer.from(
      [
        "{",
        `  "lockfileVersion": ${version},`,
        '  "packages": {',
        '    "": {"name": "demo", "version": "1.0.0"},',
        '    "node_modules/demo": {"version": "2.0.0"},',
        '    "node_modules/parent/node_modules/d\\u0065mo": {"version": "1.0.0"},',
        '    "node_modules/fixture-alias": {"name": "@fixture/actual", "version": "3.0.0"},',
        '    "packages/frontend": {"name": "@fixture/ui", "version": "4.0.0"},',
        '    "node_modules/@fixture/plain": {"version": "v5.0.0"}',
        "  },",
        '  "dependencies": {"demo": {"version": "1.0.0"}}',
        "}",
      ].join("\r\n"),
    );
    assert.deepEqual(
      osvNpmLockLines(bytes),
      new Map([
        [key("demo", "2.0.0"), 5],
        [key("demo", "1.0.0"), 6],
        [key("@fixture/actual", "3.0.0"), 7],
        [key("@fixture/ui", "4.0.0"), 8],
        [key("@fixture/plain", "v5.0.0"), 9],
      ]),
    );
  }
});

it("lets only an exact unique tuple locate when unsupported or workspace duplicates exist", () => {
  const located = {
    "node_modules/demo": {
      version: "1.0.0",
      resolved: "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
    },
    "node_modules/other": { version: "2.0.0" },
    "node_modules/range": { version: "^1.0.0" },
  };
  const candidates: [string, Record<string, unknown>][] = [
    ["packages/other-slot", { name: "demo", version: "1.0.0" }],
    ["node_modules/linked/node_modules/demo", { version: "1.0.0", link: true }],
    ["node_modules/local/node_modules/demo", { version: "1.0.0", resolved: "file:shared" }],
    [
      "node_modules/git/node_modules/demo",
      { version: "1.0.0", resolved: "git+https://example.invalid/source.git#abcdef" },
    ],
    ["packages/../node_modules/demo", { version: "1.0.0" }],
  ];
  assert.equal(osvNpmLockLines(modernLock(located))?.get(key("demo", "1.0.0")), 1);
  for (const [path, row] of candidates) {
    for (const packages of [
      { ...located, [path]: row },
      { [path]: row, ...located },
    ]) {
      const lines = osvNpmLockLines(modernLock(packages));
      assert.ok(lines);
      assert.equal(lines.has(key("demo", "1.0.0")), false, path);
      assert.equal(lines.get(key("other", "2.0.0")), 1);
      assert.equal(lines.has(key("range", "^1.0.0")), false);
    }
  }
});

it("uses the nested legacy alias only in the canonical v1 dependency representation", () => {
  const text = [
    "{",
    '  "lockfileVersion": 1,',
    '  "dependencies": {',
    '    "parent": {',
    '      "version": "1.0.0",',
    '      "dependencies": {',
    '        "alias": {"version": "npm:@fixture/actual@2.0.0"}',
    "      }",
    "    }",
    "  }",
    "}",
  ].join("\n");
  const lines = osvNpmLockLines(Buffer.from(text));
  assert.ok(lines);
  assert.equal(lines.get(key("@fixture/actual", "2.0.0")), 7);
  assert.equal(lines.has(key("alias", "2.0.0")), false);
  const hybrid = Buffer.from(
    text.replace('"lockfileVersion": 1,', '"lockfileVersion": 1, "packages": {},'),
  );
  assert.equal(osvNpmLockLines(hybrid), undefined);
});

it("rejects duplicate decoded keys, case-folded parser fields and invalid bounded input", () => {
  const inputs = [
    '{"lockfileVersion":3,"LockfileVersion":1,"packages":{}}',
    '{"lockfileVersion":3,"packages":{},"package\\u017f":{}}',
    '{"lockfileVersion":3,"packages":{},"packag\\u0065s":{}}',
    '{"lockfileVersion":3,"packages":{"demo":{"version":"1.0.0","ver\\u017fion":"2.0.0"}}}',
    '{"lockfileVersion":3,"packages":{"demo":{"version":"1.0.0"},"d\\u0065mo":{"version":"2.0.0"}}}',
    '{"lockfileVersion":3,"packages":{"demo":[]}}',
    '{"lockfileVersion":4,"packages":{}}',
    '{"lockfileVersion":3,"dependencies":{}}',
  ];
  for (const input of inputs) {
    assert.equal(osvNpmLockLines(Buffer.from(input)), undefined);
  }
  assert.equal(osvNpmLockLines(Buffer.from([0xff, 0xfe])), undefined);
  assert.equal(osvNpmLockLines(Buffer.alloc(8 * 1024 * 1024 + 1)), undefined);
});
