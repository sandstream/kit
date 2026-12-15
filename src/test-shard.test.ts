import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";

const ROOT = join(import.meta.dirname, "..");
type Shard = { index: number; total: number };
const { parseShard, selectShard, weightFrom } = (await import(
  pathToFileURL(join(ROOT, "scripts", "test-shard.mjs")).href
)) as {
  parseShard: (spec: string | undefined) => Shard | null;
  selectShard: (files: string[], shard: Shard, sizeOf: (f: string) => number) => string[];
  weightFrom: (
    table: { files?: Record<string, number> } | null,
    sizeOf: (f: string) => number,
  ) => (f: string) => number;
};

const SIZES: Record<string, number> = {
  "dist/a.test.js": 900,
  "dist/b.test.js": 700,
  "dist/c.test.js": 400,
  "dist/d.test.js": 300,
  "dist/e.test.js": 200,
  "dist/f.test.js": 100,
  "dist/g.test.js": 50,
};
const FILES = Object.keys(SIZES);
const sizeOf = (f: string) => SIZES[f] ?? 0;

describe("parseShard", () => {
  it("reads index/total", () => {
    assert.deepEqual(parseShard("2/4"), { index: 2, total: 4 });
    assert.deepEqual(parseShard("1/1"), { index: 1, total: 1 });
  });

  it("means no sharding when the value is absent or empty", () => {
    assert.equal(parseShard(undefined), null);
    assert.equal(parseShard(""), null);
  });

  it("rejects a value that is not a shard, with the variable's name", () => {
    for (const bad of ["0/4", "5/4", "2/0", "a/b", "2", "2/4/1", "-1/4", "1/65", "1.5/4", " 2/4"]) {
      assert.throws(() => parseShard(bad), /KIT_TEST_SHARD/, bad);
    }
  });
});

describe("selectShard", () => {
  const all = (total: number) =>
    Array.from({ length: total }, (_, i) => selectShard(FILES, { index: i + 1, total }, sizeOf));

  it("covers every file exactly once across the shards", () => {
    for (const total of [1, 2, 3, 4, 7]) {
      const parts = all(total).flat();
      assert.deepEqual([...parts].sort(), [...FILES].sort(), `total ${total}`);
    }
  });

  it("returns everything for 1/1", () => {
    assert.deepEqual(selectShard(FILES, { index: 1, total: 1 }, sizeOf).sort(), [...FILES].sort());
  });

  it("does not depend on the order the files were listed in", () => {
    const reversed = [...FILES].reverse();
    for (let i = 1; i <= 3; i++) {
      assert.deepEqual(
        selectShard(reversed, { index: i, total: 3 }, sizeOf),
        selectShard(FILES, { index: i, total: 3 }, sizeOf),
      );
    }
  });

  it("balances by size: no shard is more than the largest file heavier than another", () => {
    const sums = all(3).map((files) => files.reduce((n, f) => n + sizeOf(f), 0));
    assert.ok(Math.max(...sums) - Math.min(...sums) <= 900, JSON.stringify(sums));
  });

  it("gives every shard at least one file when there are enough files", () => {
    for (const files of all(4)) assert.ok(files.length >= 1);
  });

  it("returns each shard's files sorted by name", () => {
    for (const files of all(3)) assert.deepEqual(files, [...files].sort());
  });
});

describe("weightFrom", () => {
  const sizes: Record<string, number> = {
    "dist/a.test.js": 100,
    "dist/b.test.js": 300,
    "dist/new.test.js": 50,
  };
  const size = (f: string): number => sizes[f.split("\\").join("/")] ?? 0;

  it("uses the measured time, matching Windows separators to the table's", () => {
    const w = weightFrom({ files: { "dist/a.test.js": 9000, "dist/b.test.js": 3000 } }, size);
    assert.equal(w("dist/a.test.js"), 9000);
    assert.equal(w("dist\\b.test.js"), 3000);
  });

  it("weights an unknown file by size at the table's own ms-per-byte rate", () => {
    const w = weightFrom({ files: { "dist/a.test.js": 9000, "dist/b.test.js": 3000 } }, size);
    assert.equal(w("dist/new.test.js"), 50 * (12000 / 400));
  });

  it("falls back to plain size without a table", () => {
    assert.equal(weightFrom(null, size)("dist/b.test.js"), 300);
  });

  it("lets a measured heavy file pull a shard apart from its size", () => {
    const files = ["dist/a.test.js", "dist/b.test.js"];
    const w = weightFrom({ files: { "dist/a.test.js": 9000, "dist/b.test.js": 3000 } }, size);
    assert.deepEqual(selectShard(files, { index: 1, total: 2 }, w), ["dist/a.test.js"]);
    assert.deepEqual(selectShard(files, { index: 1, total: 2 }, size), ["dist/b.test.js"]);
  });
});

describe("scripts/test.mjs", () => {
  it("refuses a malformed KIT_TEST_SHARD before it runs anything", () => {
    const run = spawnSync(process.execPath, [join(ROOT, "scripts", "test.mjs")], {
      cwd: ROOT,
      env: { ...process.env, KIT_TEST_SHARD: "9/4" },
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, /KIT_TEST_SHARD/);
  });

  it("refuses a malformed KIT_TEST_CONCURRENCY before it runs anything", () => {
    const run = spawnSync(process.execPath, [join(ROOT, "scripts", "test.mjs")], {
      cwd: ROOT,
      env: { ...process.env, KIT_TEST_CONCURRENCY: "0" },
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.equal(run.status, 2);
    assert.match(run.stderr, /KIT_TEST_CONCURRENCY must be a positive integer/);
  });

  it("refuses a malformed KIT_TEST_TIMEOUT_MS before it runs anything", () => {
    const run = spawnSync(process.execPath, [join(ROOT, "scripts", "test.mjs")], {
      cwd: ROOT,
      env: { ...process.env, KIT_TEST_TIMEOUT_MS: "3m" },
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.equal(run.status, 2);
    assert.match(run.stderr, /KIT_TEST_TIMEOUT_MS must be a positive integer/);
  });
});

const { needsSecondaryMatrix, diffChangedFiles } = (await import(
  pathToFileURL(join(ROOT, "scripts", "ci-scope.mjs")).href
)) as {
  needsSecondaryMatrix: (input: {
    eventName?: string;
    changedFiles?: readonly string[] | null;
    focused?: boolean;
  }) => boolean;
  diffChangedFiles: (base: string, head: string, cwd?: string) => string[] | null;
};

function collectTestFiles(dir: string, prefix: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, entry.name);
    const rel = `${prefix}/${entry.name}`;
    if (entry.isDirectory()) out.push(...collectTestFiles(abs, rel));
    else if (entry.name.endsWith(".test.js")) out.push(rel);
  }
  return out;
}

function collectAllCompiledTests(): string[] {
  const root = collectTestFiles(join(ROOT, "dist"), "dist");
  const pkgsDir = join(ROOT, "packages");
  const workspace: string[] = [];
  if (existsSync(pkgsDir)) {
    for (const pkg of readdirSync(pkgsDir, { withFileTypes: true })) {
      if (!pkg.isDirectory()) continue;
      workspace.push(
        ...collectTestFiles(join(pkgsDir, pkg.name, "dist"), `packages/${pkg.name}/dist`),
      );
    }
  }
  return [...root, ...workspace];
}

function partitionIssues(
  expected: readonly string[],
  shards: readonly (readonly string[])[],
): { missing: string[]; duplicates: string[] } {
  const counts = new Map<string, number>();
  for (const shard of shards) {
    for (const file of shard) counts.set(file, (counts.get(file) ?? 0) + 1);
  }
  const missing = expected.filter((file) => !counts.has(file)).sort();
  const duplicates = [...counts.entries()]
    .filter(([, count]) => count > 1)
    .map(([file]) => file)
    .sort();
  return { missing, duplicates };
}

describe("scripts/test-weights.json", () => {
  // A weight for a deleted test file balances nothing and hides how stale the table is. The
  // timings themselves come only from the Windows workflow (time_files=true); this checks names.
  it("names only test files that exist in src/ or a package's src/", () => {
    const table = JSON.parse(readFileSync(join(ROOT, "scripts", "test-weights.json"), "utf8")) as {
      files: Record<string, number>;
    };
    const sourceOf = (compiled: string): string =>
      compiled
        .replace(/^dist\//, "src/")
        .replace(/^(packages\/[^/]+\/)dist\//, "$1src/")
        .replace(/\.js$/, ".ts");
    const gone = Object.keys(table.files).filter(
      (compiled) => !existsSync(join(ROOT, ...sourceOf(compiled).split("/"))),
    );
    assert.deepEqual(gone, [], "remove these entries from scripts/test-weights.json");
  });
});

describe("CI matrix partitions of 6 and 8 against compiled root and workspace tests", () => {
  const table = JSON.parse(readFileSync(join(ROOT, "scripts", "test-weights.json"), "utf8")) as {
    files: Record<string, number>;
  };
  const compiled = collectAllCompiledTests();
  const realSize = (f: string) => {
    const p = join(ROOT, ...f.split("/"));
    return existsSync(p) ? statSync(p).size : 1024;
  };
  const weight = weightFrom(table, realSize);

  it("partitions every compiled root and workspace test file exactly once across 6 and 8 shards", () => {
    assert.ok(
      compiled.some((f) => f.startsWith("dist/")),
      "must include compiled root tests",
    );
    assert.ok(
      compiled.some((f) => f.startsWith("packages/")),
      "must include compiled workspace tests",
    );
    for (const total of [6, 8]) {
      const shards = Array.from({ length: total }, (_, i) =>
        selectShard(compiled, { index: i + 1, total }, weight),
      );
      for (const s of shards) assert.ok(s.length >= 1, `empty shard in ${total}-way split`);
      assert.deepEqual(partitionIssues(compiled, shards), { missing: [], duplicates: [] });
    }
  });

  it("places a brand-new unmeasured test file into exactly one shard for both 6 and 8", () => {
    const withNew = [...compiled, "dist/unmeasured-new-suite.test.js"];
    for (const total of [6, 8]) {
      const shards = Array.from({ length: total }, (_, i) =>
        selectShard(withNew, { index: i + 1, total }, weight),
      );
      assert.deepEqual(partitionIssues(withNew, shards), { missing: [], duplicates: [] });
    }
  });

  it("detects missing files and duplicate files across shards", () => {
    const shards6 = Array.from({ length: 6 }, (_, i) =>
      selectShard(compiled, { index: i + 1, total: 6 }, weight),
    );
    const dropped = partitionIssues(compiled, shards6.slice(0, 5));
    assert.ok(dropped.missing.length > 0, "dropping a shard must report missing files");
    const duped = partitionIssues(compiled, [
      [...shards6[0]!, shards6[1]![0]!],
      ...shards6.slice(1),
    ]);
    assert.deepEqual(duped.duplicates, [shards6[1]![0]!]);
  });
});

describe("CI scope fail-closed and workflow matrix invariants", () => {
  it("fails closed on bad scope data and retains 6/8 matrices, Windows ACL check, and windows-native", () => {
    assert.equal(needsSecondaryMatrix({ eventName: "pull_request", changedFiles: null }), true);
    assert.equal(needsSecondaryMatrix({ eventName: "pull_request", changedFiles: [] }), true);
    assert.equal(needsSecondaryMatrix({ eventName: "push", changedFiles: ["README.md"] }), true);
    assert.equal(
      needsSecondaryMatrix({ eventName: "pull_request", changedFiles: ["docs/../src/a.ts"] }),
      true,
    );
    assert.equal(
      needsSecondaryMatrix({ eventName: "pull_request", changedFiles: [".claude/commands/x.md"] }),
      true,
    );
    assert.equal(diffChangedFiles("not-a-sha", "also-bad", ROOT), null);

    const ciYml = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
    const winYml = readFileSync(join(ROOT, ".github", "workflows", "windows.yml"), "utf8");
    assert.match(ciYml, /shard:\s*\[1,\s*2,\s*3,\s*4,\s*5,\s*6\]/);
    assert.match(winYml, /shard:\s*\[1,\s*2,\s*3,\s*4,\s*5,\s*6,\s*7,\s*8\]/);
    assert.match(winYml, /dist\/memory\/pal-authority-windows\.test\.js/);
    assert.match(winYml, /^\s{2}windows-native:/m);
  });
});
