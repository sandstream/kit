import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { extractPrBlockers, renderPrBlockersText } from "./review-pr-blockers.js";
import type { ReviewReport } from "./commands/review.js";

describe("extractPrBlockers", () => {
  it("returns ok with zero blockers when all stages pass and have no failures", () => {
    const report: ReviewReport = {
      ok: true,
      failed: [],
      stages: [
        {
          stage: "check",
          ok: true,
          summary: { pass: 2, fail: 0, warn: 1, skip: 0 },
          findings: [
            { category: "security", name: "secrets", status: "pass", detail: "none" },
            {
              category: "security",
              name: "notice",
              status: "warn",
              detail: "non-blocking advisory",
            },
          ],
        },
      ],
    };
    const summary = extractPrBlockers(report);
    assert.equal(summary.ok, true);
    assert.equal(summary.blocker_count, 0);
    assert.deepEqual(summary.blockers, []);
    assert.equal(renderPrBlockersText(summary), true);
  });

  it("collects fail rows, blocking warn rows in failed stages, and fallback stage failures", () => {
    const report: ReviewReport = {
      ok: false,
      failed: ["check", "standards", "adr"],
      stages: [
        {
          stage: "check",
          ok: false,
          summary: { pass: 1, fail: 1, warn: 0, skip: 0 },
          findings: [
            { category: "security", name: "ok-row", status: "pass", detail: "fine" },
            {
              category: "security",
              name: "secrets",
              status: "fail",
              detail: "1 leaked key",
              files: ["src/a.ts"],
            },
          ],
        },
        {
          stage: "standards",
          ok: false,
          summary: { pass: 0, fail: 0, warn: 1, skip: 0 },
          findings: [
            { category: "standards", name: "hooks", status: "warn", detail: "outdated hook" },
          ],
        },
        {
          stage: "adr",
          ok: false,
          summary: { pass: 0, fail: 0, warn: 0, skip: 0 },
          findings: [],
        },
      ],
    };
    const summary = extractPrBlockers(report);
    assert.equal(summary.ok, false);
    assert.equal(summary.blocker_count, 3);
    assert.deepEqual(
      summary.blockers.map((b) => `${b.stage}:${b.name}:${b.status}`),
      ["check:secrets:fail", "standards:hooks:warn", "adr:adr:fail"],
    );
    assert.deepEqual(summary.blockers[0]?.files, ["src/a.ts"]);
    assert.equal(renderPrBlockersText(summary), false);
  });
});
