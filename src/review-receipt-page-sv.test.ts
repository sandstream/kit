import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SV_RECEIPT_PAGE_COPY } from "./review-receipt-page-sv.js";

describe("SV_RECEIPT_PAGE_COPY locale dictionary", () => {
  it("provides non-empty localized labels for all five not-checked categories and limits", () => {
    assert.ok(SV_RECEIPT_PAGE_COPY.title.length > 0);
    assert.ok(SV_RECEIPT_PAGE_COPY.notCheckedHeading.length > 0);
    assert.ok(SV_RECEIPT_PAGE_COPY.limitsBody.length >= 2);
    assert.ok(SV_RECEIPT_PAGE_COPY.ciSummary(3, 1, 2).includes("3"));
    for (const key of [
      "skipped-checks",
      "missing-tools",
      "platforms-not-run",
      "gate-without-fresh-proof",
      "no-human-review",
    ] as const) {
      assert.ok(SV_RECEIPT_PAGE_COPY.categories[key].length > 0, key);
    }
  });
});
