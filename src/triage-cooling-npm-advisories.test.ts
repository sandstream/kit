/**
 * The cooling waiver also reads the npm advisory DB (the registry's bulk endpoint, the source `npm
 * audit` reads), so a fix that `npm audit` demands is not held while OSV lacks the npm record.
 * Measured 2026-12-04: GHSA-w3gc-668g-rf8f (cross-spawn >=7.0.0 <7.1.1) was in the npm advisory DB,
 * while OSV had only a CVE alias with git ranges, and the cooling period held 7.1.1.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { applyCooling, defaultCoolingDeps, type CoolingDeps } from "./triage-cooling.js";
import { npmAdvisoryLookup, rangeCovers } from "./triage-cooling-npm-advisories.js";
import { localServices, lock, npmAdvisory, report, vuln } from "./triage-cooling.test-support.js";

const GHSA = "GHSA-w3gc-668g-rf8f";

describe("applyCooling: the npm advisory DB as a second waiver source", () => {
  const { osv, bulk, state, publish, project, run } = localServices();
  const locked = () => project({ "package.json": "{}", "package-lock.json": lock("7.1.0") });

  it("waives the first fix the npm advisory DB names when OSV has no npm record", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5, "7.1.2": 5 }, "7.1.2");
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.1")]);
    const r = await run(locked(), "7.1.1");
    assert.match(r.output, /cooling: waived, 7\.1\.1 fixes GHSA-w3gc-668g-rf8f/);
    assert.match(r.output, /source: npm advisory DB/);
    assert.match(r.output, /current 7\.1\.0 from the project lockfile/);
    assert.equal(r.passed, true);
  });

  it("holds when neither source lists an advisory", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5 }, "7.1.1");
    const r = await run(locked(), "7.1.1");
    assert.match(r.output, /CRITICAL: cooling: 7\.1\.1 was published 5 days ago/);
    assert.equal(r.passed, false);
  });

  it("holds when the registry errors and OSV is empty, and says so", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5 }, "7.1.1");
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.1")]);
    state.bulkDown = true;
    const r = await run(locked(), "7.1.1");
    assert.ok(state.bulkCalls > 0);
    assert.match(r.output, /was published 5 days ago/);
    assert.match(r.output, /npm advisory DB could not be read/);
    assert.equal(r.passed, false);
  });

  it("waives as before when OSV has the advisory, and names OSV as the source", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5 }, "7.1.1");
    osv.set("fixture@7.1.0", [vuln(GHSA, "7.1.1")]);
    const r = await run(locked(), "7.1.1");
    assert.match(
      r.output,
      /cooling: waived, 7\.1\.1 fixes GHSA-w3gc-668g-rf8f \(.*; source: OSV\)/,
    );
    assert.equal(r.passed, true);
  });
});

describe("applyCooling: what the npm advisory DB must not waive", () => {
  const { osv, bulk, state, publish, project, run, url } = localServices();
  const locked = () => project({ "package.json": "{}", "package-lock.json": lock("7.1.0") });

  it("holds when the candidate is affected by the same advisory", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5 }, "7.1.1");
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.2")]);
    const r = await run(locked(), "7.1.1");
    assert.doesNotMatch(r.output, /waived/);
    assert.equal(r.passed, false);
  });

  it("holds a newer release than the first fix the npm advisory DB names", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5, "7.1.2": 5 }, "7.1.2");
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.1")]);
    const r = await run(locked(), "7.1.2");
    assert.match(r.output, /the first release that fixes GHSA-w3gc-668g-rf8f is fixture@7\.1\.1/);
    assert.equal(r.passed, false);
  });

  it("holds when OSV refuses the waiver, whatever the npm advisory DB says", async () => {
    publish({ "7.1.0": 300, "7.1.1": 100, "7.1.2": 5 }, "7.1.2");
    osv.set("fixture@7.1.0", [vuln("GHSA-aaaa-bbbb-cccc", "7.1.1")]);
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.2")]);
    const r = await run(locked(), "7.1.2");
    assert.match(r.output, /the first release that fixes GHSA-aaaa-bbbb-cccc is fixture@7\.1\.1/);
    assert.equal(r.passed, false);
  });

  it("does not ask the registry for advisories under air-gap, as before", async () => {
    publish({ "7.1.0": 300, "7.1.1": 5 }, "7.1.1");
    bulk.set("fixture", [npmAdvisory(GHSA, ">=7.0.0 <7.1.1")]);
    const deps: CoolingDeps = {
      ...defaultCoolingDeps,
      env: { KIT_NPM_REGISTRY: url() },
      airGap: async () => ({ enabled: true, mirrors: {} }),
    };
    const input = { passed: true, output: report("7.1.1") };
    const r = await applyCooling(locked(), "npm", "fixture", input, deps);
    assert.match(r.output, /advisories not queried: air-gap is on/);
    assert.equal(state.bulkCalls, 0);
    assert.equal(r.passed, false);
  });
});

describe("rangeCovers: the vulnerable_versions ranges the npm advisory DB gives", () => {
  it("reads comparator sets and unions, with or without a space after the operator", () => {
    assert.equal(rangeCovers(">=7.0.0 <7.1.1", [7, 1, 0]), true);
    assert.equal(rangeCovers(">=7.0.0 <7.1.1", [7, 1, 1]), false);
    assert.equal(rangeCovers("< 6.0.6 || >= 7.0.0 < 7.0.5", [6, 0, 9]), false);
    assert.equal(rangeCovers("<6.0.6 || >=7.0.0 <7.0.5", [7, 0, 4]), true);
    assert.equal(rangeCovers("<=1.2.3", [1, 2, 3]), true);
    assert.equal(rangeCovers("=1.2.3", [1, 2, 4]), false);
    assert.equal(rangeCovers("*", [9, 9, 9]), true);
  });

  it("compares a stable version with a prerelease bound as npm does", () => {
    assert.equal(rangeCovers("<0.0.0-0", [0, 0, 0]), false);
    assert.equal(rangeCovers(">=2.0.0-rc.1", [2, 0, 0]), true);
  });

  it("returns null for a range it cannot read, so the caller fails closed", () => {
    for (const range of ["^1.2.0", "~1.2", "1.x", "", null]) {
      assert.equal(rangeCovers(range, [1, 2, 3]), null, String(range));
    }
  });
});

describe("npmAdvisoryLookup: reading the bulk answer", () => {
  const lookup = (answer: unknown) => npmAdvisoryLookup(async () => answer, "https://r.example/");

  it("posts to the bulk endpoint of the registry it is given, with both versions", async () => {
    const seen: unknown[] = [];
    const ask = npmAdvisoryLookup(
      async (u, body) => (seen.push(u, body), {}),
      "https://r.example/",
    );
    assert.deepEqual(await ask("@s/p", ["1.0.0", "1.0.1"]), []);
    assert.deepEqual(seen, [
      "https://r.example/-/npm/v1/security/advisories/bulk",
      { "@s/p": ["1.0.0", "1.0.1"] },
    ]);
  });

  it("names an advisory by its GHSA id, else by the registry id, and keeps a missing range as null", async () => {
    const got = await lookup({
      p: [npmAdvisory(GHSA, "<1.0.0"), { id: 7, url: "https://x/evil\nline" }, "junk"],
    })("p", ["1.0.0"]);
    assert.deepEqual(got, [
      { id: GHSA, vulnerable: "<1.0.0" },
      { id: "npm-advisory-7", vulnerable: null },
    ]);
  });

  it("returns null for a failed or malformed answer, never an empty list", async () => {
    for (const answer of [null, "text", [], { p: "not a list" }]) {
      assert.equal(await lookup(answer)("p", ["1.0.0"]), null, JSON.stringify(answer));
    }
    const thrown = npmAdvisoryLookup(() => Promise.reject(new Error("reset")), "https://r.example");
    assert.equal(await thrown("p", ["1.0.0"]), null);
  });
});
