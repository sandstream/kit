/**
 * OSV orders no versions in its "GitHub Actions" ecosystem, so kit reads the ranges itself.
 * Shape-only records: the ranges copy the shapes GitHub's converter writes, nothing else.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { actionVersionHit, versionTriple, type ActionVuln } from "./gha-action-ranges.js";

const NAME = "example-org/example-action";
const names = new Set([NAME]);

function record(entry: Record<string, unknown>): ActionVuln {
  return {
    id: "GHSA-0000-0000-0000",
    affected: [{ package: { name: NAME, ecosystem: "GitHub Actions" }, ...entry }],
  };
}

const ranged = (...events: Record<string, string>[]) =>
  record({ ranges: [{ type: "ECOSYSTEM", events }] });

describe("versionTriple", () => {
  it("reads a release with or without v, and pads a short one", () => {
    assert.deepEqual(versionTriple("v4.1.2"), [4, 1, 2]);
    assert.deepEqual(versionTriple("41"), [41, 0, 0]);
    assert.deepEqual(versionTriple("3.28"), [3, 28, 0]);
    assert.equal(versionTriple("main"), null);
    assert.equal(versionTriple("1.2.3-rc.1"), null);
  });
});

describe("actionVersionHit", () => {
  it("covers a version inside introduced..fixed and names the fixed version", () => {
    const vuln = ranged({ introduced: "0" }, { fixed: "46.0.1" });
    assert.deepEqual(actionVersionHit(vuln, names, "45.0.7"), { affected: true, fixed: "46.0.1" });
    assert.deepEqual(actionVersionHit(vuln, names, "v45.0.7"), { affected: true, fixed: "46.0.1" });
  });

  it("does not cover the fixed version or a later one", () => {
    const vuln = ranged({ introduced: "0" }, { fixed: "46.0.1" });
    assert.equal(actionVersionHit(vuln, names, "46.0.1").affected, false);
    assert.equal(actionVersionHit(vuln, names, "47.0.0").affected, false);
  });

  it("reads a major-only fixed version as x.0.0", () => {
    const vuln = ranged({ introduced: "0" }, { fixed: "41" });
    assert.deepEqual(actionVersionHit(vuln, names, "40.2.0"), { affected: true, fixed: "41.0.0" });
    assert.equal(actionVersionHit(vuln, names, "41.0.0").affected, false);
  });

  it("does not cover a version below introduced", () => {
    const vuln = ranged({ introduced: "3.26.11" }, { fixed: "3.28.3" });
    assert.equal(actionVersionHit(vuln, names, "3.26.10").affected, false);
    assert.equal(actionVersionHit(vuln, names, "3.27.0").affected, true);
  });

  it("covers last_affected inclusively and names no fixed version", () => {
    const vuln = ranged({ introduced: "1.0.0" }, { last_affected: "1.4.0" });
    assert.deepEqual(actionVersionHit(vuln, names, "1.4.0"), { affected: true, fixed: null });
    assert.equal(actionVersionHit(vuln, names, "1.4.1").affected, false);
  });

  it("ends an open range at last_known_affected_version_range instead of covering every later release", () => {
    const vuln = record({
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.26.11" }] }],
      database_specific: { last_known_affected_version_range: "< 3.0.0" },
    });
    assert.equal(actionVersionHit(vuln, names, "2.30.0").affected, true);
    assert.equal(actionVersionHit(vuln, names, "3.0.0").affected, false);
    assert.equal(actionVersionHit(vuln, names, "4.31.0").affected, false);
  });

  it("covers every release from introduced when an open range has no end to read", () => {
    const vuln = ranged({ introduced: "2.0.0" });
    assert.equal(actionVersionHit(vuln, names, "9.0.0").affected, true);
  });

  it("fails closed on an unreadable fixed version", () => {
    const vuln = ranged({ introduced: "0" }, { fixed: "not-a-version" });
    assert.deepEqual(actionVersionHit(vuln, names, "1.0.0"), { affected: true, fixed: null });
  });

  it("matches a versions list exactly: the moving tag 1 is not release 1.0.0", () => {
    const vuln = record({ versions: ["1"] });
    assert.equal(actionVersionHit(vuln, names, "1.0.0").affected, false);
    assert.equal(actionVersionHit(record({ versions: ["1.2.3"] }), names, "v1.2.3").affected, true);
  });

  it("reads only entries for this action in the GitHub Actions ecosystem", () => {
    const vuln: ActionVuln = {
      affected: [
        { package: { name: "other-org/other", ecosystem: "GitHub Actions" }, versions: ["1.0.0"] },
        { package: { name: NAME, ecosystem: "npm" }, versions: ["1.0.0"] },
      ],
    };
    assert.equal(actionVersionHit(vuln, names, "1.0.0").affected, false);
  });

  it("matches the package name case-insensitively", () => {
    const vuln: ActionVuln = {
      affected: [
        {
          package: { name: "Example-Org/Example-Action", ecosystem: "GitHub Actions" },
          versions: ["2.0.0"],
        },
      ],
    };
    assert.equal(actionVersionHit(vuln, names, "2.0.0").affected, true);
  });
});
