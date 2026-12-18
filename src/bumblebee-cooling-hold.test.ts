import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { coolingHold, isStaleCatalogWarning, stableReleases } from "./bumblebee-cooling-hold.js";

const now = Date.parse("2026-12-18T08:00:00Z");
const release = (tag: string, published_at: string, extra: object = {}) => ({
  tag_name: tag,
  published_at,
  ...extra,
});

describe("stableReleases", () => {
  it("keeps stable releases and drops drafts and prereleases", () => {
    const payload = [
      release("v0.2.1", "2026-12-09T10:00:00Z"),
      release("v0.3.0-rc.1", "2026-12-15T10:00:00Z", { prerelease: true }),
      release("v0.3.0", "2026-12-16T10:00:00Z", { draft: true }),
      release("v0.1.2", "2026-06-18T15:14:54Z"),
    ];
    assert.deepEqual(stableReleases(payload), [
      { version: "0.2.1", publishedAt: "2026-12-09T10:00:00Z" },
      { version: "0.1.2", publishedAt: "2026-06-18T15:14:54Z" },
    ]);
  });

  it("reads nothing it cannot fully parse", () => {
    for (const payload of [
      null,
      { message: "API rate limit exceeded" },
      [release("nightly", "2026-12-09T10:00:00Z")],
      [release("v0.2.1", "yesterday")],
      [{ tag_name: "v0.2.1" }],
      [null],
    ]) {
      assert.equal(stableReleases(payload), null, JSON.stringify(payload));
    }
  });
});

describe("coolingHold", () => {
  const v021 = { version: "0.2.1", publishedAt: "2026-12-09T10:00:00Z" };
  const v012 = { version: "0.1.2", publishedAt: "2026-06-18T15:14:54Z" };

  it("holds the age warning while every newer release is cooling, until the oldest has cooled", () => {
    assert.deepEqual(coolingHold("0.1.2", [v021, v012], 14, now), {
      held: true,
      versions: ["0.2.1"],
      endsAt: "2026-12-23T10:00:00.000Z",
    });
    const after = Date.parse("2026-12-23T10:00:00Z");
    assert.deepEqual(coolingHold("0.1.2", [v021, v012], 14, after), {
      held: false,
      reason: "0.2.1 is outside the cooling period",
    });
  });

  it("does not hold when one newer release has cooled, even if a later one has not", () => {
    const v020 = { version: "0.2.0", publishedAt: "2026-11-01T10:00:00Z" };
    assert.equal(coolingHold("0.1.2", [v021, v020, v012], 14, now).held, false);
  });

  it("fails closed on everything it cannot decide", () => {
    const future = { version: "0.2.1", publishedAt: "2027-01-01T00:00:00Z" };
    const cases: [Parameters<typeof coolingHold>, string][] = [
      [["0.1.2", null, 14, now], "the release list could not be read"],
      [["0.1.2", [v012], 14, now], "no release newer than 0.1.2"],
      [["0.2.1", [v021, v012], 14, now], "no release newer than 0.2.1"],
      [["0.1.2", [v021], 0, now], "the cooling period is off"],
      [["0.1.2", [future], 14, now], "a release date is in the future"],
    ];
    for (const [args, reason] of cases) {
      assert.deepEqual(coolingHold(...args), { held: false, reason }, JSON.stringify(args));
    }
  });
});

describe("isStaleCatalogWarning", () => {
  it("covers only the catalog-age warning, never an unscanned tree or a finding", () => {
    assert.equal(isStaleCatalogWarning({ status: "warn", evidenceStatus: "stale" }), true);
    assert.equal(isStaleCatalogWarning({ status: "warn", evidenceStatus: "unavailable" }), false);
    assert.equal(isStaleCatalogWarning({ status: "warn" }), false);
    assert.equal(isStaleCatalogWarning({ status: "fail", evidenceStatus: "stale" }), false);
  });
});

describe("run-supply-chain-check.mjs", () => {
  const script = readFileSync(
    join(import.meta.dirname, "..", "scripts", "run-supply-chain-check.mjs"),
    "utf8",
  );

  it("holds only the stale row, and reads the period from committed config, not the environment", () => {
    assert.match(script, /hold\?\.held === true && isStaleCatalogWarning\(r\)/);
    assert.match(script, /limitFrom\(await supplyChainConfig\(process\.cwd\(\)\), \{\}\)/);
    assert.match(script, /r\.status === "fail" \|\|/);
  });
});
