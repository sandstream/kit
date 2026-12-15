import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { exceededThresholds, hasScopeThresholds, ReviewSchema } from "./config-review.js";
import type { ScopeReport } from "./scope.js";

const report = (growth: number | null, outside: number, testShare: number | null, faked = 0) =>
  ({
    growth,
    outOfSet: { count: outside },
    testShare,
    fakedCalls: Array.from({ length: faked }, () => ({ path: "src/q.ts" })),
    testOracle: [] as ScopeReport["testOracle"],
    loosened: [] as ScopeReport["loosened"],
  }) as ScopeReport;

describe("[review] thresholds", () => {
  it("reports only when no threshold is set", () => {
    assert.deepEqual(exceededThresholds(report(10.9, 36, 0.62)), []);
    assert.deepEqual(exceededThresholds(report(10.9, 36, 0.62), {}), []);
  });

  it("names each threshold the branch is over, never one it only meets", () => {
    const review = { max_growth: 2, max_new_files: 36, max_test_share: 0.5 };
    assert.deepEqual(exceededThresholds(report(10.9, 36, 0.62), review), [
      { key: "max_growth", value: 10.9, max: 2 },
      { key: "max_test_share", value: 0.62, max: 0.5 },
    ]);
    assert.deepEqual(exceededThresholds(report(null, 0, null), review), []);
  });

  it("flag_faked_calls fails only when set to true and a faked call was found", () => {
    assert.deepEqual(exceededThresholds(report(1, 0, 0, 1), { flag_faked_calls: true }), [
      { key: "flag_faked_calls", value: 1, max: 0 },
    ]);
    assert.deepEqual(exceededThresholds(report(1, 0, 0, 1), { flag_faked_calls: false }), []);
    assert.deepEqual(exceededThresholds(report(1, 0, 0, 1)), []);
    assert.deepEqual(exceededThresholds(report(1, 0, 0, 0), { flag_faked_calls: true }), []);
    assert.equal(ReviewSchema.safeParse({ flag_faked_calls: "yes" }).success, false);
  });

  it("validates the values", () => {
    assert.equal(ReviewSchema.safeParse({ max_growth: 2.5, max_new_files: 0 }).success, true);
    for (const bad of [{ max_growth: 0 }, { max_new_files: 1.5 }, { max_test_share: 1.2 }])
      assert.equal(ReviewSchema.safeParse(bad).success, false, JSON.stringify(bad));
  });
});

describe("[review] flag_loosened", () => {
  const loosened = (settings: string[]) =>
    ({
      ...report(1, 0, 0),
      loosened: settings.map((setting) => ({
        file: ".kit.toml",
        setting,
        before: "1",
        after: "2",
      })),
    }) as ScopeReport;

  it("fails only when on and a setting was loosened", () => {
    const one = loosened(["standards.general.max_duplication_pct"]);
    assert.deepEqual(exceededThresholds(one, { flag_loosened: true }), [
      { key: "flag_loosened", value: 1, max: 0 },
    ]);
    assert.deepEqual(exceededThresholds(one), []);
    assert.deepEqual(exceededThresholds(loosened([]), { flag_loosened: true }), []);
  });

  it("is on when the branch itself removed or turned off flag_loosened", () => {
    assert.deepEqual(exceededThresholds(loosened(["review.flag_loosened"]), {}), [
      { key: "flag_loosened", value: 1, max: 0 },
    ]);
  });
});

describe("hasScopeThresholds", () => {
  it("is true only for a number or switch kit scope holds a branch to", () => {
    assert.equal(hasScopeThresholds(undefined), false);
    assert.equal(hasScopeThresholds({}), false);
    assert.equal(hasScopeThresholds({ max_behind: 5 }), false);
    assert.equal(hasScopeThresholds({ flag_faked_calls: false }), false);
    assert.equal(hasScopeThresholds({ max_growth: 2 }), true);
    assert.equal(hasScopeThresholds({ max_new_files: 0 }), true);
    assert.equal(hasScopeThresholds({ max_test_share: 0.5 }), true);
    assert.equal(hasScopeThresholds({ flag_test_oracle: true }), true);
    assert.equal(hasScopeThresholds({ flag_loosened: true }), true);
  });
});
