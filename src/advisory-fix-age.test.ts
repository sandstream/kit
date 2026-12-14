import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  extractFixAgeFromOsv,
  formatAdvisoryWithFixAge,
  formatFixAgeDays,
  lookupAdvisoryFixAges,
} from "./advisory-fix-age.js";

const NOW = Date.parse("2026-12-14T00:00:00Z");

describe("extractFixAgeFromOsv and formatFixAgeDays", () => {
  it("computes whole days since advisory publication when a fix exists", () => {
    assert.equal(formatFixAgeDays("2026-11-30T00:00:00Z", NOW), "14d");
    assert.equal(formatFixAgeDays("invalid", NOW), "-");
    const fixed = extractFixAgeFromOsv(
      {
        published: "2026-11-14T00:00:00Z",
        affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "1.2.3" }] }] }],
      },
      NOW,
    );
    assert.equal(fixed.hasFix, true);
    assert.equal(fixed.days, 30);
    assert.equal(fixed.label, "30d");
  });

  it("reports no-fix when affected ranges carry no fixed event", () => {
    const unfixed = extractFixAgeFromOsv(
      {
        published: "2026-11-14T00:00:00Z",
        affected: [{ ranges: [{ events: [{ introduced: "0" }] }] }],
      },
      NOW,
    );
    assert.equal(unfixed.hasFix, false);
    assert.equal(unfixed.label, "no-fix");
  });
});

describe("lookupAdvisoryFixAges and row formatting", () => {
  it("resolves GHSA ids via injected fetch and tolerates failed lookups", async () => {
    const map = await lookupAdvisoryFixAges(
      ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "not-an-id"],
      {
        nowMs: NOW,
        fetchFn: async (url) => {
          if (url.includes("GHSA-aaaa-bbbb-cccc")) {
            return {
              ok: true,
              json: async () => ({
                published: "2026-12-04T00:00:00Z",
                affected: [{ ranges: [{ events: [{ fixed: "2.0.0" }] }] }],
              }),
            };
          }
          return { ok: false, json: async () => ({}) };
        },
      },
    );
    assert.equal(map.get("GHSA-aaaa-bbbb-cccc"), "10d");
    assert.equal(map.get("GHSA-dddd-eeee-ffff"), "-");
    assert.equal(map.has("not-an-id"), false);

    const row = formatAdvisoryWithFixAge(
      {
        severity: "high",
        package: "lodash",
        id: "GHSA-aaaa-bbbb-cccc",
        title: "Prototype pollution",
      },
      map.get("GHSA-aaaa-bbbb-cccc"),
    );
    assert.match(row, /^high\s+fix:10d\s+lodash\s+GHSA-aaaa-bbbb-cccc/);
  });
});
