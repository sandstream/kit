import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { loosenedKitSettings, loosenedSettings, loosenedStrictness } from "./scope-loosened.js";
import { commit, initRepo } from "./scope-fixture.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { tsStrictness, type ReadRepoFile } from "./type-strictness.js";

const files =
  (map: Record<string, string>): ReadRepoFile =>
  (rel) =>
    map[rel];
const ts = (text: string) => tsStrictness(files({ "tsconfig.json": text }));

describe("loosenedKitSettings", () => {
  it("a raised or removed limit and a switch turned off are looser; a tightened one is not", () => {
    const before =
      "[standards]\nenforce = true\n[standards.general]\nmax_duplication_pct = 5\nmax_file_lines = 400\n[review]\nmax_growth = 2.0\nflag_test_oracle = true\n";
    const after =
      "[standards.general]\nmax_duplication_pct = 12\nmax_file_lines = 300\n[review]\nflag_test_oracle = false\n";
    assert.deepEqual(loosenedKitSettings(before, after), [
      {
        file: ".kit.toml",
        setting: "standards.general.max_duplication_pct",
        before: "5",
        after: "12",
      },
      { file: ".kit.toml", setting: "review.max_growth", before: "2", after: "removed" },
      { file: ".kit.toml", setting: "standards.enforce", before: "true", after: "removed" },
      { file: ".kit.toml", setting: "review.flag_test_oracle", before: "true", after: "false" },
    ]);
  });

  it("a [standards.general] limit is compared with kit's default when unset", () => {
    assert.deepEqual(
      loosenedKitSettings(undefined, "[standards.general]\nmax_duplication_pct = 20\n"),
      [
        {
          file: ".kit.toml",
          setting: "standards.general.max_duplication_pct",
          before: "5 (default)",
          after: "20",
        },
      ],
    );
    const removedLooseOne = loosenedKitSettings(
      "[standards.general]\nmax_duplication_pct = 9\n",
      "",
    );
    assert.deepEqual(removedLooseOne, [], "removing 9 falls back to the stricter default 5");
  });

  it("an unparseable side compares nothing", () => {
    assert.deepEqual(loosenedKitSettings("[review]\nmax_growth = 2\n", "[review"), []);
  });
});

describe("loosenedStrictness", () => {
  it("strict true → false names each setting that went off", () => {
    const out = loosenedStrictness(
      ts('{ "compilerOptions": { "strict": true } }'),
      ts('{ "compilerOptions": { "strict": false } }'),
    );
    assert.deepEqual(
      out.map((l) => `${l.setting} ${l.before}→${l.after}`),
      ["strict true→false", "noImplicitAny true→unset", "strictNullChecks true→unset"],
    );
  });

  it("nothing when the setting stays on, was never on, or the head cannot be read", () => {
    const on = ts('{ "compilerOptions": { "strict": true } }');
    assert.deepEqual(loosenedStrictness(on, on), []);
    assert.deepEqual(
      loosenedStrictness(ts("{}"), ts('{ "compilerOptions": { "strict": false } }')),
      [],
    );
    assert.deepEqual(loosenedStrictness(on, ts('{ "extends": "@scope/base" }')), []);
  });
});

describe("loosenedSettings on a git branch", () => {
  it("reads base and head through git, extends included, and ignores the working tree", async (t) => {
    const dir = initRepo("kit-loosened-", { "src/a.ts": 2 });
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "config"));
    writeFileSync(join(dir, "tsconfig.json"), '{ "extends": "./config/base.json" }\n');
    writeFileSync(join(dir, "config", "base.json"), '{ "compilerOptions": { "strict": true } }\n');
    writeFileSync(join(dir, "pyproject.toml"), "[tool.mypy]\nstrict = true\n");
    const base = commit(dir, "strict base");
    writeFileSync(join(dir, "config", "base.json"), '{ "compilerOptions": { "strict": false } }\n');
    writeFileSync(join(dir, "pyproject.toml"), "[tool.mypy]\nstrict = false\n");
    const head = commit(dir, "loosen");
    writeFileSync(join(dir, "pyproject.toml"), "[tool.mypy]\nstrict = true\n");
    const out = await loosenedSettings(dir, base, head);
    assert.deepEqual(
      out.map((l) => `${l.file} ${l.setting} ${l.before}→${l.after}`),
      [
        "tsconfig.json strict true→false",
        "tsconfig.json noImplicitAny true→unset",
        "tsconfig.json strictNullChecks true→unset",
        "pyproject.toml strict true→false",
      ],
    );
  });
});
