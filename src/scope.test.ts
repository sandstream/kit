import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";

import { measureScope, TEST_PATH, type ScopeReport } from "./scope.js";
import { buildScopeFixture, commit, git, grow, initRepo } from "./scope-fixture.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** The three numbers as the research note's table prints them. */
function shape(r: ScopeReport) {
  return {
    growth: r.growth?.toFixed(1),
    changed: r.changedLines,
    outside: r.outOfSet.count,
    existingProd: r.outOfSet.existingProd.length,
    newProd: r.outOfSet.newProd,
    added: [r.added.test, r.added.prod],
  };
}

describe("measureScope on the 480 → 5,228 review-loop fixture", () => {
  let fx: { dir: string; commits: string[] };
  before(() => {
    fx = buildScopeFixture();
  });
  after(() => rmTemp(fx.dir));
  const at = (round: number, start?: string) =>
    measureScope({ cwd: fx.dir, base: "main", head: fx.commits[round], start });
  const logic = ["src/KeybindingsSettings.logic.ts"];

  it("round 1: 1.5× growth, 19 files outside the feature's 3, 246 : 485", async () => {
    const r = await at(1);
    assert.equal(r.start, fx.commits[0]);
    assert.equal(r.startLines, 480);
    assert.equal(r.startFiles, 3);
    assert.deepEqual(shape(r), {
      growth: "1.5",
      changed: 731,
      outside: 19,
      existingProd: 3,
      newProd: logic,
      added: [246, 485],
    });
    assert.ok(r.outOfSet.tests.includes("src/Sidebar.browser.test.tsx"));
  });

  it("round 3: growth crosses 2×", async () => {
    const r = await at(3);
    assert.deepEqual(shape(r), {
      growth: "2.6",
      changed: 1233,
      outside: 21,
      existingProd: 5,
      newProd: logic,
      added: [578, 655],
    });
  });

  it("round 19: 10.9×, 36 files outside (20 existing production files), tests 62%", async () => {
    const r = await at(19);
    assert.deepEqual(shape(r), {
      growth: "10.9",
      changed: 5228,
      outside: 36,
      existingProd: 20,
      newProd: logic,
      added: [3234, 1994],
    });
    assert.equal(r.outOfSet.tests.length, 15);
    assert.equal(r.testShare?.toFixed(2), "0.62");
  });

  it("--start moves the anchor; the default base is the default branch", async () => {
    const r = await measureScope({ cwd: fx.dir, head: fx.commits[19], start: fx.commits[1] });
    assert.equal(r.startLines, 731);
    assert.equal(r.outOfSet.count, 17);
    await assert.rejects(
      measureScope({ cwd: fx.dir, start: "main" }),
      /not a commit between the base/,
    );
    await assert.rejects(measureScope({ cwd: fx.dir, base: "no-such-ref" }), /not a commit/);
  });
});

describe("TEST_PATH", () => {
  it("counts the test files of each ecosystem and nothing else", () => {
    const tests = [
      "src/a.test.ts",
      "src/Sidebar.browser.test.tsx",
      "src/Panel.spec.jsx",
      "tests/a.ts",
      "pkg/__tests__/x.js",
      "app/x_test.go",
      "test_x.py",
      "tools/test_keys.py",
      "tools/keys_test.py",
    ];
    const prod = ["src/a.ts", "src/latest.ts", "app/test.go", "tools/contest_x.py", "testing/x.ts"];
    assert.deepEqual(
      tests.filter((p) => !TEST_PATH.test(p)),
      [],
    );
    assert.deepEqual(
      prod.filter((p) => TEST_PATH.test(p)),
      [],
    );
  });
});

describe("measureScope portability", () => {
  it("lists paths with spaces as git stores them, new and existing apart", async (t) => {
    const dir = initRepo("kit scope spaced ", { "lib/old file.ts": 5 });
    t.after(() => rmTemp(dir));
    grow(dir, "src/feature one.ts", 10, "f");
    commit(dir, "feature");
    grow(dir, "lib/old file.ts", 3, "g");
    grow(dir, "src/new dir/Solver Core.ts", 4, "s");
    grow(dir, "src/new dir/Solver Core.test.ts", 6, "t");
    commit(dir, "round 1");
    const r = await measureScope({ cwd: dir });
    assert.deepEqual(r.outOfSet, {
      count: 3,
      newProd: ["src/new dir/Solver Core.ts"],
      existingProd: ["lib/old file.ts"],
      tests: ["src/new dir/Solver Core.test.ts"],
    });
    assert.equal(r.growth, 2.3);
  });
});

describe("measureScope: behind the default branch", () => {
  it("counts the commits main gained since the branch left it, which growth cannot see", async (t) => {
    const dir = initRepo("kit-scope-behind-", { "src/a.ts": 5 });
    t.after(() => rmTemp(dir));
    grow(dir, "src/feature.ts", 10, "f");
    commit(dir, "feature");
    const before = await measureScope({ cwd: dir, base: "main" });
    assert.deepEqual(before.behind, { ref: "main", commits: 0 });
    git(dir, "checkout", "-q", "main");
    for (const tag of ["m1", "m2", "m3"]) {
      grow(dir, `src/${tag}.ts`, 2, tag);
      commit(dir, `main ${tag}`);
    }
    git(dir, "checkout", "-q", "feature");
    const after = await measureScope({ cwd: dir, base: "main" });
    assert.deepEqual(after.behind, { ref: "main", commits: 3 });
    assert.equal(after.growth, before.growth, "growth is from the merge-base, so it did not move");
  });
});
