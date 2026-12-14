import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { collectSpecificFreeze, specificFreezeKeys } from "./standards-specific-freeze.js";
import type { SpecificScanResult } from "./check-standards-specific.js";

const cwd = join("/", "repo");
const eslint = { id: "eslint", label: "ESLint" };
const tsc = { id: "tsc", label: "tsc --noEmit" };

describe("specificFreezeKeys", () => {
  const previous = [
    "typescript/eslint:src/a.ts#no-unused-vars",
    "typescript/eslint:src/b.ts#eqeqeq",
    "typescript/tsc:src/old.ts:4",
  ];

  it("keeps the frozen keys of a linter that did not run", () => {
    const scan: SpecificScanResult = {
      language: "typescript",
      runs: [
        { spec: eslint, findings: [], didNotRun: true },
        { spec: tsc, findings: [{ file: join(cwd, "src", "c.ts"), line: 2 }], didNotRun: false },
      ],
    };
    const out = specificFreezeKeys(cwd, scan, previous);
    assert.deepEqual(out.keys.sort(), [
      "typescript/eslint:src/a.ts#no-unused-vars",
      "typescript/eslint:src/b.ts#eqeqeq",
      "typescript/tsc:src/c.ts:2",
    ]);
    assert.deepEqual(out.notRun, [{ id: "eslint", label: "ESLint", kept: 2 }]);
  });

  it("replaces the keys of a linter that ran, dropping its stale ones", () => {
    const scan: SpecificScanResult = {
      language: "typescript",
      runs: [
        { spec: eslint, findings: [], didNotRun: false },
        { spec: tsc, findings: [], didNotRun: false },
      ],
    };
    assert.deepEqual(specificFreezeKeys(cwd, scan, previous), { keys: [], notRun: [] });
  });

  it("does not keep another language's or another tool's keys by prefix", () => {
    const scan: SpecificScanResult = {
      language: "typescript",
      runs: [{ spec: { id: "es", label: "es" }, findings: [], didNotRun: true }],
    };
    const out = specificFreezeKeys(cwd, scan, [...previous, "python/es:x.py"]);
    assert.deepEqual(out.keys, []);
    assert.deepEqual(out.notRun, [{ id: "es", label: "es", kept: 0 }]);
  });
});

describe("specificFreezeKeys — optional dead-code linters", () => {
  const knip = { id: "knip", label: "knip (dead code)" };
  const scan: SpecificScanResult = {
    language: "typescript",
    runs: [{ spec: knip, findings: [], didNotRun: true }],
  };

  it("an absent optional linter with nothing frozen is not reported", () => {
    assert.deepEqual(specificFreezeKeys(cwd, scan, []), { keys: [], notRun: [] });
  });

  it("an absent optional linter keeps and reports what it froze before", () => {
    const out = specificFreezeKeys(cwd, scan, ["typescript/knip:src/a.ts#exports:x"]);
    assert.deepEqual(out.keys, ["typescript/knip:src/a.ts#exports:x"]);
    assert.deepEqual(out.notRun, [{ ...knip, kept: 1 }]);
  });
});

describe("collectSpecificFreeze", () => {
  it("an unsupported language freezes nothing", async () => {
    assert.deepEqual(await collectSpecificFreeze(process.cwd(), "haskell", ["haskell/x:y"]), {
      keys: [],
      notRun: [],
    });
  });
});
