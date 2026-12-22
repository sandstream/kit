/**
 * ADR-0014, "What must exist before level B starts", item 2: the area file list exists, and a test
 * fails when a source file has no area or two areas.
 *
 * `contracts/areas.json` gives each area exact paths and prefixes. A file's area is its exact
 * entry, or else its longest matching prefix, so a file cannot be in two areas. This test holds
 * the rest: every source file under `src/` has an area, no path or prefix is listed twice, every
 * entry still matches a file, and an exact entry is there only to override a prefix or place a
 * file no prefix covers.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  areaOf,
  areaProblems,
  isAreaSourceFile,
  listAreaSourceFiles,
  parseAreas,
} from "./areas.js";

const ROOT = join(import.meta.dirname, "..");

const fixture = parseAreas({
  areas: [
    {
      id: 1,
      key: "keys",
      name: "Keys",
      adrs: [],
      owner: "person",
      prefix: ["src/secrets"],
      exact: ["src/check-secrets.ts"],
    },
    {
      id: 2,
      key: "supply",
      name: "Supply",
      adrs: [],
      owner: "person",
      prefix: ["src/check-", "src/scan"],
      exact: [],
    },
  ],
});

describe("areaOf", () => {
  it("takes the exact entry before any prefix", () => {
    assert.equal(areaOf(fixture, "src/check-secrets.ts")?.key, "keys");
  });

  it("takes the longest matching prefix", () => {
    assert.equal(areaOf(fixture, "src/check-tools.ts")?.key, "supply");
    assert.equal(areaOf(fixture, "src/secrets-set.ts")?.key, "keys");
  });

  it("returns undefined for a file no entry covers", () => {
    assert.equal(areaOf(fixture, "src/browser.ts"), undefined);
  });
});

describe("areaProblems", () => {
  it("names a file with no area", () => {
    assert.deepEqual(
      areaProblems(fixture, [
        "src/check-secrets.ts",
        "src/scan.ts",
        "src/secrets.ts",
        "src/browser.ts",
      ]),
      ["src/browser.ts has no area"],
    );
  });

  it("names an entry that matches no file", () => {
    const problems = areaProblems(fixture, ["src/check-secrets.ts", "src/scan.ts"]);
    assert.deepEqual(problems, ["keys: prefix src/secrets matches no source file"]);
  });

  it("names an exact entry that only repeats its own prefix", () => {
    const areas = parseAreas({
      areas: [
        {
          id: 1,
          key: "keys",
          name: "Keys",
          adrs: [],
          owner: "person",
          prefix: ["src/secrets"],
          exact: ["src/secrets.ts"],
        },
      ],
    });
    assert.deepEqual(areaProblems(areas, ["src/secrets.ts"]), [
      "keys: exact src/secrets.ts repeats its prefix",
    ]);
  });

  it("names a path or prefix listed twice", () => {
    const areas = parseAreas({
      areas: [
        {
          id: 1,
          key: "keys",
          name: "Keys",
          adrs: [],
          owner: "person",
          prefix: ["src/scan"],
          exact: ["src/x.ts"],
        },
        {
          id: 2,
          key: "supply",
          name: "Supply",
          adrs: [],
          owner: "person",
          prefix: ["src/scan"],
          exact: ["src/x.ts"],
        },
      ],
    });
    assert.deepEqual(areaProblems(areas, ["src/scan.ts", "src/x.ts"]), [
      "prefix src/scan is listed in keys and supply",
      "exact src/x.ts is listed in keys and supply",
    ]);
  });
});

describe("parseAreas", () => {
  it("refuses an area without an owner or with an unknown key", () => {
    assert.throws(
      () =>
        parseAreas({
          areas: [{ id: 1, key: "keys", name: "Keys", adrs: [], prefix: [], exact: [] }],
        }),
      /owner/,
    );
    assert.throws(
      () =>
        parseAreas({
          areas: [
            {
              id: 1,
              key: "keys",
              name: "K",
              adrs: [],
              owner: "person",
              prefix: [],
              exact: [],
              extra: 1,
            },
          ],
        }),
      /extra/,
    );
  });
});

describe("isAreaSourceFile", () => {
  it("counts source files and leaves tests, test support and declarations out", () => {
    assert.equal(isAreaSourceFile("src/scan.ts"), true);
    assert.equal(isAreaSourceFile("src/scan.test.ts"), false);
    assert.equal(isAreaSourceFile("src/check-run.test-support.ts"), false);
    assert.equal(isAreaSourceFile("src/types.d.ts"), false);
    assert.equal(isAreaSourceFile("src/gitleaks-rules.json"), false);
  });
});

describe("contracts/areas.json", () => {
  const areas = parseAreas(JSON.parse(readFileSync(join(ROOT, "contracts", "areas.json"), "utf8")));
  const files = listAreaSourceFiles(ROOT);

  it("gives every source file under src/ exactly one area, with no stale or repeated entry", () => {
    assert.ok(files.length > 1000, `expected the whole source tree, found ${files.length} files`);
    assert.deepEqual(areaProblems(areas, files), []);
  });

  it("has the eight areas of ADR-0014, each owned by the person until an owner agent is named", () => {
    assert.deepEqual(
      areas.map((area) => `${area.id} ${area.key}`),
      [
        "1 keys",
        "2 supply",
        "3 gates",
        "4 review",
        "5 audit",
        "6 memory",
        "7 platform",
        "8 surface",
      ],
    );
    for (const area of areas) assert.equal(area.owner, "person", area.key);
  });

  it("keeps the command files in the command surface (ADR-0014 section 1)", () => {
    for (const file of files.filter((path) => path.startsWith("src/commands/"))) {
      assert.equal(areaOf(areas, file)?.key, "surface", file);
    }
  });
});
