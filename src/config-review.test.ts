import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { exceededThresholds, ReviewSchema } from "./config-review.js";
import type { ScopeReport } from "./scope.js";

const report = (growth: number | null, outside: number, testShare: number | null) =>
  ({ growth, outOfSet: { count: outside }, testShare }) as ScopeReport;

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

  it("validates the values", () => {
    assert.equal(ReviewSchema.safeParse({ max_growth: 2.5, max_new_files: 0 }).success, true);
    for (const bad of [{ max_growth: 0 }, { max_new_files: 1.5 }, { max_test_share: 1.2 }])
      assert.equal(ReviewSchema.safeParse(bad).success, false, JSON.stringify(bad));
  });
});
