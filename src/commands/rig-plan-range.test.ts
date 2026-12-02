/**
 * `kit rig plan` accepted a `[[defect]]` whose `line_start..line_end` were not the lines its own
 * patch changes: declared at line 7, patch `@@ -3 +3 @@`. An oracle reviewer that flagged line 3
 * then scored recall 0% (kit-research relai-agent-eval-loop-vs-kit, E4). `plan` now refuses such
 * a corpus, using the range `kit rig plant` derives (`plantedRange`, src/rig/plant.ts).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { defectRangeProblems, parseManifest } from "../rig/manifest.js";

const adjacentCli = resolve(import.meta.dirname, "../cli.js");
const CLI = existsSync(adjacentCli)
  ? adjacentCli
  : resolve(import.meta.dirname, "../../dist/cli.js");

const manifest = (file: string, start: number, end: number) => `[input]
repo = "acme/webapp"
commit = "${"d".repeat(40)}"
prompt = "prompt.md"

[[defect]]
id = "d1"
file = "${file}"
line_start = ${start}
line_end = ${end}
kind = "missing-check"
split = "holdout"
patch = "d1.diff"

[[control]]
id = "c1"
patch = "c1.diff"
`;

/** One 8-line file whose line 3 is changed: the patch `kit rig plant` would store. */
const PATCH = [
  "diff --git a/src/app.ts b/src/app.ts",
  "--- a/src/app.ts",
  "+++ b/src/app.ts",
  "@@ -3 +3 @@",
  "-  if (!token) return deny();",
  "+  if (token === undefined) return deny();",
  "",
].join("\n");

function plan(toml: string, patch = PATCH, args: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "kit-rig-range-"));
  try {
    writeFileSync(join(dir, "rig.toml"), toml);
    writeFileSync(join(dir, "prompt.md"), "Review this diff.\n");
    writeFileSync(join(dir, "d1.diff"), patch);
    writeFileSync(join(dir, "c1.diff"), "");
    return spawnSync(process.execPath, [CLI, "rig", "plan", ...args], {
      cwd: dir,
      env: { ...process.env, HOME: dir, USERPROFILE: dir, NODE_NO_WARNINGS: "1" },
      encoding: "utf8",
    });
  } finally {
    rmTemp(dir);
  }
}

describe("kit rig plan: a defect's range must be in its own patch", () => {
  it("accepts a defect declared on the lines its patch changes", () => {
    for (const [start, end] of [
      [3, 3],
      [2, 4],
    ]) {
      const r = plan(manifest("src/app.ts", start, end));
      assert.equal(r.status, 0, r.stderr);
    }
  });

  it("refuses a range that does not overlap the patch's changed lines", () => {
    for (const args of [[], ["--json"]]) {
      const r = plan(manifest("src/app.ts", 7, 7), PATCH, args);
      assert.equal(r.status, 1, r.stdout);
      assert.match(r.stderr, /d1.*lines 7-7.*changes src\/app\.ts lines 3-3/);
    }
  });

  it("refuses a defect whose file is not the file its patch changes", () => {
    const r = plan(manifest("src/other.ts", 3, 3));
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, /d1.*src\/other\.ts.*patch changes src\/app\.ts/);
  });

  it("names a patch it cannot read as a unified diff, without refusing it", () => {
    const r = plan(manifest("src/app.ts", 7, 7), "not a diff\n");
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /d1.*not read as a unified diff.*not checked/);
  });
});

describe("defectRangeProblems", () => {
  const TWO_FILES = [
    "--- a/src/other.ts",
    "+++ b/src/other.ts",
    "@@ -40,2 +40,2 @@",
    "--- a/src/app.ts",
    "+++ b/src/app.ts",
    "@@ -3 +3 @@",
  ].join("\r\n");

  it("reads the section of a multi-file patch that changes the defect's file", () => {
    const files = { "d1.diff": TWO_FILES };
    const ok = defectRangeProblems(parseManifest(manifest("src/app.ts", 3, 3)), files);
    assert.deepEqual(ok, { refused: [], unread: [] });
    const off = defectRangeProblems(parseManifest(manifest("src/app.ts", 40, 41)), files);
    assert.match(off.refused.join(), /lines 40-41 of src\/app\.ts.*lines 3-3/);
  });

  it("reads a git patch whose header pair follows its diff line", () => {
    const files = {
      "d1.diff": PATCH + PATCH.replace(/app\.ts/g, "b.ts").replace("-3 +3", "-9 +9"),
    };
    const m = parseManifest(manifest("src/b.ts", 9, 9));
    assert.deepEqual(defectRangeProblems(m, files), { refused: [], unread: [] });
  });
});
