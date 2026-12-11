import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadBaseline,
  loadBaselineForGate,
  saveBaseline,
  baselineGet,
  baselineSet,
  droppedEntries,
  BASELINE_FILE,
  type Baseline,
} from "./baseline.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "kit-baseline-"));
}

describe("loadBaseline", () => {
  it("returns empty-baseline when file does not exist", async () => {
    const dir = tmp();
    try {
      const b = await loadBaseline(dir);
      assert.equal(b.version, 1);
      assert.deepEqual(b.categories, {});
    } finally {
      rmTemp(dir);
    }
  });

  it("reads + parses existing baseline JSON", async () => {
    const dir = tmp();
    try {
      writeFileSync(
        join(dir, BASELINE_FILE),
        JSON.stringify({
          version: 1,
          generated: "2026-01-01T00:00:00Z",
          categories: {
            tests: { untested_files: ["src/a.ts", "src/b.ts"] },
          },
        }),
      );
      const b = await loadBaseline(dir);
      assert.deepEqual(b.categories.tests.untested_files, ["src/a.ts", "src/b.ts"]);
    } finally {
      rmTemp(dir);
    }
  });

  it("rejects unsupported version", async () => {
    const dir = tmp();
    try {
      writeFileSync(
        join(dir, BASELINE_FILE),
        JSON.stringify({ version: 2, generated: "x", categories: {} }),
      );
      await assert.rejects(() => loadBaseline(dir), /unsupported baseline version: 2/);
    } finally {
      rmTemp(dir);
    }
  });

  it("rejects malformed JSON with file-context error", async () => {
    const dir = tmp();
    try {
      writeFileSync(join(dir, BASELINE_FILE), "{not-json");
      await assert.rejects(
        () => loadBaseline(dir),
        new RegExp(`failed to read ${BASELINE_FILE.replace(".", "\\.")}`),
      );
    } finally {
      rmTemp(dir);
    }
  });

  it("rejects version:1 with no categories object (was a latent baselineGet crash)", async () => {
    const dir = tmp();
    try {
      writeFileSync(join(dir, BASELINE_FILE), JSON.stringify({ version: 1 }));
      await assert.rejects(() => loadBaseline(dir), /missing 'categories' object/);
    } finally {
      rmTemp(dir);
    }
  });
});

// Regression: a malformed / tampered `.kit-baseline.json` MUST NOT crash the gate.
// It used to throw an uncaught exception out of `kit check` (empty stdout in --json —
// a denial-of-verdict). loadBaselineForGate fails CLOSED: ignore the file (empty
// baseline suppresses nothing → every finding gates) and report the reason.
describe("loadBaselineForGate (fail-closed, never throws)", () => {
  const CASES: Array<[string, string]> = [
    ["no version field", JSON.stringify({ categories: {} })],
    ["version:1 but no categories", JSON.stringify({ version: 1 })],
    ["unsupported version", JSON.stringify({ version: 2, categories: {} })],
    ["not JSON at all", "this is not json {{{"],
    ["JSON array, not object", "[1,2,3]"],
    ["literal null", "null"],
  ];
  for (const [name, content] of CASES) {
    it(`ignores ${name} and returns an empty baseline`, async () => {
      const dir = tmp();
      try {
        writeFileSync(join(dir, BASELINE_FILE), content);
        const { baseline, ignored } = await loadBaselineForGate(dir);
        assert.equal(baseline.version, 1);
        assert.deepEqual(baseline.categories, {}, "must suppress nothing");
        assert.ok(ignored, "must report why the baseline was ignored");
        // and the empty baseline is safe to query without throwing
        assert.deepEqual(baselineGet(baseline, "tests", "untested_files"), []);
      } finally {
        rmTemp(dir);
      }
    });
  }

  it("no file → empty baseline, ignored=null (normal case, not an error)", async () => {
    const dir = tmp();
    try {
      const { baseline, ignored } = await loadBaselineForGate(dir);
      assert.equal(ignored, null);
      assert.deepEqual(baseline.categories, {});
    } finally {
      rmTemp(dir);
    }
  });

  it("valid baseline → loaded, ignored=null", async () => {
    const dir = tmp();
    try {
      writeFileSync(
        join(dir, BASELINE_FILE),
        JSON.stringify({
          version: 1,
          generated: "x",
          categories: { tests: { untested_files: ["src/a.ts"] } },
        }),
      );
      const { baseline, ignored } = await loadBaselineForGate(dir);
      assert.equal(ignored, null);
      assert.deepEqual(baselineGet(baseline, "tests", "untested_files"), ["src/a.ts"]);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("baselineGet / baselineSet", () => {
  it("baselineGet returns [] for missing category+key", () => {
    const b: Baseline = { version: 1, generated: "x", categories: {} };
    assert.deepEqual(baselineGet(b, "tests", "untested_files"), []);
  });

  it("baselineSet sorts entries and is idempotent", () => {
    const b: Baseline = { version: 1, generated: "x", categories: {} };
    baselineSet(b, "tests", "untested_files", ["b", "a", "c"]);
    assert.deepEqual(b.categories.tests.untested_files, ["a", "b", "c"]);
    // Re-set with same set → identical sorted output.
    baselineSet(b, "tests", "untested_files", ["c", "a", "b"]);
    assert.deepEqual(b.categories.tests.untested_files, ["a", "b", "c"]);
  });

  it("baselineSet with empty array drops the key (and category if empty)", () => {
    const b: Baseline = {
      version: 1,
      generated: "x",
      categories: { tests: { untested_files: ["a"] } },
    };
    baselineSet(b, "tests", "untested_files", []);
    assert.equal(b.categories.tests, undefined);
  });

  it("baselineSet preserves other keys when dropping one", () => {
    const b: Baseline = {
      version: 1,
      generated: "x",
      categories: { tests: { untested_files: ["a"], slow_files: ["b"] } },
    };
    baselineSet(b, "tests", "untested_files", []);
    assert.equal(b.categories.tests.untested_files, undefined);
    assert.deepEqual(b.categories.tests.slow_files, ["b"]);
  });

  it("baselineSet creates category lazily", () => {
    const b: Baseline = { version: 1, generated: "x", categories: {} };
    baselineSet(b, "design", "a11y", ["color-contrast"]);
    assert.deepEqual(b.categories.design.a11y, ["color-contrast"]);
  });
});

describe("saveBaseline", () => {
  it("writes the JSON + updates `generated` timestamp", async () => {
    const dir = tmp();
    try {
      const b: Baseline = {
        version: 1,
        generated: "1970-01-01T00:00:00.000Z",
        categories: { tests: { untested_files: ["src/x.ts"] } },
      };
      const before = Date.now();
      await saveBaseline(b, dir);
      const after = Date.now();
      const text = readFileSync(join(dir, BASELINE_FILE), "utf-8");
      const parsed = JSON.parse(text);
      assert.deepEqual(parsed.categories.tests.untested_files, ["src/x.ts"]);
      const ts = Date.parse(parsed.generated);
      assert.ok(ts >= before && ts <= after, "generated timestamp updated");
    } finally {
      rmTemp(dir);
    }
  });

  it("round-trips load → save → load", async () => {
    const dir = tmp();
    try {
      const b: Baseline = {
        version: 1,
        generated: "x",
        categories: { tests: { untested_files: ["a", "b"] } },
      };
      await saveBaseline(b, dir);
      const reloaded = await loadBaseline(dir);
      assert.deepEqual(reloaded.categories.tests.untested_files, ["a", "b"]);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("droppedEntries (a re-freeze prunes stale keys)", () => {
  it("names each frozen entry that matches no current finding, not a changed value", () => {
    const before: Baseline = {
      version: 1,
      generated: "x",
      categories: {
        standards: {
          complexity: ["v1:src/a.ts:function:gone#0", "v1:src/a.ts:function:kept#0"],
          complexity_metrics: [
            "v1:src/a.ts:function:gone#0|ccn=20|length=90",
            "v1:src/a.ts:function:kept#0|ccn=30|length=95",
          ],
          size_metrics: ["src/big.ts|lines=700"],
          duplication: ["src/a.ts|src/b.ts", "src/c.ts|src/d.ts"],
        },
      },
    };
    const after = structuredClone(before);
    // What `kit standards freeze` does: replace every key with the current findings.
    baselineSet(after, "standards", "complexity", ["v1:src/a.ts:function:kept#0"]);
    baselineSet(after, "standards", "complexity_metrics", [
      "v1:src/a.ts:function:kept#0|ccn=28|length=95",
    ]);
    baselineSet(after, "standards", "size_metrics", ["src/big.ts|lines=650"]);
    baselineSet(after, "standards", "duplication", ["src/c.ts|src/d.ts"]);
    assert.deepEqual(droppedEntries(before, after), [
      { category: "standards", key: "complexity", entry: "v1:src/a.ts:function:gone#0" },
      {
        category: "standards",
        key: "complexity_metrics",
        entry: "v1:src/a.ts:function:gone#0|ccn=20|length=90",
      },
      { category: "standards", key: "duplication", entry: "src/a.ts|src/b.ts" },
    ]);
  });
});
