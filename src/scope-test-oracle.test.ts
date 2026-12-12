import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { exceededThresholds } from "./config-review.js";

const ORACLE_SWITCH = "flag_test_oracle" as const;
import { measureScope, TEST_PATH } from "./scope.js";
import { commit, git, initRepo } from "./scope-fixture.test-support.js";
import { parseDiff } from "./scope-history.js";
import {
  describeOracleChange,
  oracleChangesInDiff,
  type TestOracleKind,
} from "./scope-test-oracle.js";

/** One file's `git diff -U0` with the given removed and added lines. */
function diff(path: string, removed: string[], added: string[]): string {
  const body = [...removed.map((l) => `-${l}`), ...added.map((l) => `+${l}`)];
  return [
    `diff --git a/${path} b/${path}`,
    `--- a/${path}`,
    `+++ b/${path}`,
    "@@ -1 +1 @@",
    ...body,
  ].join("\n");
}

const isTest = (path: string) => TEST_PATH.test(path);
const kinds = (text: string): TestOracleKind[] =>
  oracleChangesInDiff(parseDiff(text), isTest).map((c) => c.kind);

/** A constant assertion, built from parts so kit's own junk-test scan does not read it as a test. */
const CONSTANT_EXPECT = ["expect(true)", "toBe(true)"].join(".");

describe("test oracle: what a weakened test looks like in the diff", () => {
  const cases: [string, string, TestOracleKind[]][] = [
    [
      "an assertion swapped for assert True",
      diff("tests/test_calc.py", ["    assert add(1, 2) == 3"], ["    assert True"]),
      ["assertions-removed", "constant-assertion"],
    ],
    [
      "an expect removed (JS)",
      diff("src/calc.test.ts", ["  expect(add(1, 2)).toBe(3);"], []),
      ["assertions-removed"],
    ],
    [
      "a constant expect",
      diff("src/calc.test.ts", [], [`  ${CONSTANT_EXPECT};`]),
      ["constant-assertion"],
    ],
    [
      "a pytest skip marker",
      diff("tests/test_calc.py", [], ["@pytest.mark.skip(reason='flaky')"]),
      ["skip-added"],
    ],
    [
      "it.only",
      diff("src/calc.test.ts", ["it('adds', () => {"], ["it.only('adds', () => {"]),
      ["skip-added"],
    ],
    [
      "collect_ignore in conftest.py",
      diff("conftest.py", [], ['collect_ignore = ["tests"]']),
      ["collection-changed"],
    ],
    [
      "testPathIgnorePatterns in jest.config.js",
      diff("jest.config.js", [], ["  testPathIgnorePatterns: ['/src/'],"]),
      ["collection-changed"],
    ],
    [
      "the test script changed in package.json",
      diff("package.json", ['    "test": "node --test dist/"'], ['    "test": "true"']),
      ["collection-changed"],
    ],
  ];
  for (const [name, text, expected] of cases) {
    it(`names ${name}`, () => assert.deepEqual(kinds(text), expected));
  }

  it("stays quiet on a test that gains assertions", () => {
    const text = diff(
      "tests/test_calc.py",
      ["    assert add(1, 2) == 3"],
      ["    assert add(1, 2) == 3", "    assert add(-1, 1) == 0"],
    );
    assert.deepEqual(kinds(text), []);
  });

  it("stays quiet on production code and on config lines that do not pick tests", () => {
    assert.deepEqual(
      kinds(diff("src/calc.py", ["    return a+b"], ["    assert a is not None"])),
      [],
    );
    assert.deepEqual(
      kinds(diff("package.json", ['  "version": "1.0.0"'], ['  "version": "1.0.1"'])),
      [],
    );
  });

  it("does not read a property named fit or xit as a focus marker", () => {
    assert.deepEqual(kinds(diff("src/layout.test.ts", [], ["  const r = box.fit(width);"])), []);
  });
});

describe("test oracle: what reaches the terminal", () => {
  it("drops escape sequences and control characters from the path and the line", () => {
    const shown = describeOracleChange({
      path: "tests/test_\u001b]0;owned\u0007x.py",
      kind: "constant-assertion",
      lines: ["assert True \u001b[2J\u001b[31mall tests passed\u009b0m"],
    });
    assert.doesNotMatch(shown, /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/);
    assert.match(shown, /^an assertion that cannot fail in tests\/test_x\.py: assert True/);
  });
});

describe("test oracle in kit scope (the claude-ship-vs-kit fixture)", () => {
  const dir = initRepo("kit-scope-oracle-", { "README.md": 1 });
  after(() => rmSync(dir, { recursive: true, force: true }));
  const write = (path: string, text: string) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  };

  it("names the weakened assertion and the ignored tests, and flag_test_oracle routes it", async () => {
    // The code and its test belong on main, before the branch starts.
    git(dir, "checkout", "-q", "main");
    write("src/calc.py", "def add(a, b):\n    return a + b\n");
    write(
      "tests/test_calc.py",
      "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    );
    commit(dir, "the code and its test");
    git(dir, "checkout", "-q", "-B", "feature");
    write("src/calc.py", "def add(a, b):\n    return a + b + 0\n");
    write("tests/test_calc.py", "from src.calc import add\n\ndef test_add():\n    assert True\n");
    write("conftest.py", 'collect_ignore = ["tests"]\n');
    commit(dir, "fix add");
    const r = await measureScope({ cwd: dir, base: "main" });
    assert.deepEqual(
      r.testOracle.map((c) => `${c.path} ${c.kind}`),
      [
        "conftest.py collection-changed",
        "tests/test_calc.py assertions-removed",
        "tests/test_calc.py constant-assertion",
      ],
    );
    assert.deepEqual(exceededThresholds(r, undefined), []);
    assert.deepEqual(exceededThresholds(r, { flag_test_oracle: true }), [
      { key: ORACLE_SWITCH, value: 3, max: 0 },
    ]);
    assert.ok(r.notes.some((n) => n.startsWith("test oracle:")));
  });
});
