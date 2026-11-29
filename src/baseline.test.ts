import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs, {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import {
  loadBaseline,
  loadBaselineForGate,
  saveBaseline,
  baselineGet,
  baselineSet,
  BASELINE_FILE,
  type Baseline,
  type BaselineIssue,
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
describe("loadBaselineForGate with damaged input", () => {
  const CASES: [string, string | Buffer, BaselineIssue["status"]][] = [
    ["no version field", '{"categories":{}}', "malformed"],
    ["version:1 but no categories", '{"version":1}', "malformed"],
    ["unsupported version", '{"version":2,"categories":{}}', "unsupported"],
    ["not JSON at all", "fixture-private-baseline-data {{{", "malformed"],
    ["JSON array, not object", "[1,2,3]", "malformed"],
    ["literal null", "null", "malformed"],
    ["invalid UTF-8", Buffer.from([0xff]), "malformed"],
    ["an array category", '{"version":1,"categories":{"scan":[]}}', "malformed"],
    ["a string list value", '{"version":1,"categories":{"scan":{"findings":"x"}}}', "malformed"],
    ["non-string entries", '{"version":1,"categories":{"scan":{"findings":[1]}}}', "malformed"],
    ["duplicate keys", '{"version":1,"categories":{},"categor\\u0069es":{}}', "malformed"],
  ];
  for (const [name, content, status] of CASES) {
    it(`ignores ${name} and returns an empty baseline`, async () => {
      const dir = tmp();
      try {
        writeFileSync(join(dir, BASELINE_FILE), content);
        const { baseline, ignored, issue } = await loadBaselineForGate(dir);
        assert.equal(baseline.version, 1);
        assert.deepEqual(baseline.categories, {}, "must suppress nothing");
        assert.ok(ignored, "must report why the baseline was ignored");
        assert.deepEqual(issue, { status, detail: ignored });
        assert.doesNotMatch(ignored, /fixture-private-baseline-data/);
        // and the empty baseline is safe to query without throwing
        assert.deepEqual(baselineGet(baseline, "tests", "untested_files"), []);
      } finally {
        rmTemp(dir);
      }
    });
  }
});

describe("loadBaselineForGate with absent or valid input", () => {
  it("no file → empty baseline, ignored=null (normal case, not an error)", async () => {
    const dir = tmp();
    try {
      const { baseline, ignored, issue } = await loadBaselineForGate(dir);
      assert.equal(ignored, null);
      assert.equal(issue, undefined);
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
      const { baseline, ignored, issue } = await loadBaselineForGate(dir);
      assert.equal(ignored, null);
      assert.equal(issue, undefined);
      assert.deepEqual(baselineGet(baseline, "tests", "untested_files"), ["src/a.ts"]);
    } finally {
      rmTemp(dir);
    }
  });

  it("accepts a legacy baseline without generated metadata", async (t) => {
    const dir = tmp();
    t.after(() => rmTemp(dir));
    const categories = { scan: { findings: ["fixture"] } };
    writeFileSync(join(dir, BASELINE_FILE), JSON.stringify({ version: 1, categories }));
    const { baseline, ignored } = await loadBaselineForGate(dir);
    assert.equal(ignored, null);
    assert.deepEqual(baseline.categories, categories);
  });

  it("keeps empty baselines independent when two loads have no file", async (t) => {
    const dir = tmp();
    t.after(() => rmTemp(dir));
    const first = await loadBaseline(dir);
    baselineSet(first, "scan", "findings", ["fixture"]);
    assert.deepEqual((await loadBaseline(dir)).categories, {});
  });
});

describe("loadBaselineForGate file boundaries", () => {
  it("reports a permission error as unavailable without echoing native details", async (t) => {
    const dir = tmp();
    t.after(() => rmTemp(dir));
    const target = join(dir, BASELINE_FILE);
    const lstat = fs.lstatSync;
    const mock = t.mock.method(fs, "lstatSync", (...args: Parameters<typeof lstat>) => {
      if (typeof args[0] === "string" && relative(target, args[0]) === "") {
        throw Object.assign(new Error("fixture-private-baseline-path"), { code: "EACCES" });
      }
      return lstat(...args);
    });
    syncBuiltinESMExports();
    try {
      const { baseline, ignored, issue } = await loadBaselineForGate(dir);
      assert.deepEqual(baseline.categories, {});
      assert.ok(issue);
      assert.equal(issue.status, "unavailable");
      assert.equal(ignored, issue.detail);
      assert.doesNotMatch(issue.detail, /fixture-private-baseline-path/);
      await assert.rejects(
        () => loadBaseline(dir),
        /failed to read.*baseline file could not be read/,
      );
    } finally {
      mock.mock.restore();
      syncBuiltinESMExports();
    }
  });

  for (const kind of ["directory", "oversized"] as const) {
    it(`reports ${kind} baseline input as unsupported`, async (t) => {
      const dir = tmp();
      t.after(() => rmTemp(dir));
      const target = join(dir, BASELINE_FILE);
      if (kind === "directory") mkdirSync(target);
      else {
        writeFileSync(target, "");
        truncateSync(target, 8 * 1024 * 1024 + 1);
      }
      const { baseline, issue } = await loadBaselineForGate(dir);
      assert.deepEqual(baseline.categories, {});
      assert.equal(issue?.status, "unsupported");
    });
  }

  it(
    "does not read a symlinked baseline",
    { skip: process.platform === "win32" ? "file symlinks can require Windows privileges" : false },
    async (t) => {
      const dir = tmp();
      t.after(() => rmTemp(dir));
      const target = join(dir, "linked.json");
      writeFileSync(target, '{"version":1,"categories":{"scan":{"findings":["fixture"]}}}');
      symlinkSync(target, join(dir, BASELINE_FILE));
      const { baseline, issue } = await loadBaselineForGate(dir);
      assert.deepEqual(baseline.categories, {});
      assert.equal(issue?.status, "unsupported");
    },
  );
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
