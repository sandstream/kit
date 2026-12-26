import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  firstFixedAbove,
  osvRecords,
  sameOsvName,
  triple,
  type OsvVuln,
} from "./osv-first-fixed.js";

const record = (name: string, type: string, events: Record<string, string>[]): OsvVuln => ({
  id: "GHSA-2222-3333-4444",
  affected: [{ package: { name }, ranges: [{ type, events }] }],
});

describe("firstFixedAbove", () => {
  const fixed: Record<string, string>[] = [{ introduced: "0" }, { fixed: "2.0.1" }];

  it("reads SEMVER and ECOSYSTEM ranges, and not GIT ones", () => {
    const pkg = { ecosystem: "PyPI", name: "example-pkg" };
    assert.deepEqual(
      firstFixedAbove(record("example-pkg", "SEMVER", fixed), pkg, [2, 0, 0]),
      [2, 0, 1],
    );
    assert.deepEqual(
      firstFixedAbove(record("example-pkg", "ECOSYSTEM", fixed), pkg, [2, 0, 0]),
      [2, 0, 1],
    );
    const git: Record<string, string>[] = [{ introduced: "0" }, { fixed: "4f2a9c1e" }];
    assert.equal(firstFixedAbove(record("example-pkg", "GIT", git), pkg, [2, 0, 0]), null);
  });

  it("takes the smallest fix above the current version, only in a range that covers it", () => {
    const pkg = { ecosystem: "npm", name: "example-pkg" };
    const two: Record<string, string>[] = [
      { introduced: "0" },
      { fixed: "1.0.5" },
      { introduced: "2.0.0" },
      ...fixed.slice(1),
    ];
    assert.deepEqual(
      firstFixedAbove(record("example-pkg", "SEMVER", two), pkg, [2, 0, 0]),
      [2, 0, 1],
    );
    const later: Record<string, string>[] = [{ introduced: "3.0.0" }, { fixed: "3.0.1" }];
    assert.equal(firstFixedAbove(record("example-pkg", "SEMVER", later), pkg, [2, 0, 0]), null);
  });
});

describe("osvRecords", () => {
  it("calls a split answer unknown, unless the part it has names a malicious package", () => {
    const vulns = [{ id: "MAL-1" }, { id: "GHSA-x" }, { bad: 1 }];
    assert.deepEqual(osvRecords({ vulns }), vulns.slice(0, 2));
    assert.deepEqual(osvRecords({}), []);
    assert.equal(osvRecords(null), null);
    assert.equal(osvRecords({ vulns: [{ id: "GHSA-x" }], next_page_token: "t" }), null);
    assert.deepEqual(osvRecords({ vulns, next_page_token: "t" }), [{ id: "MAL-1" }]);
  });
});

describe("sameOsvName", () => {
  it("normalises a PyPI name as PEP 503 does, and compares other ecosystems exactly", () => {
    assert.equal(sameOsvName({ ecosystem: "PyPI", name: "example-pkg" }, "Example__Pkg"), true);
    assert.equal(sameOsvName({ ecosystem: "PyPI", name: "example-pkg" }, "example.pkg"), true);
    assert.equal(sameOsvName({ ecosystem: "npm", name: "example-pkg" }, "example_pkg"), false);
    assert.equal(sameOsvName({ name: "example-pkg" }, "Example-Pkg"), false);
    assert.equal(sameOsvName({ ecosystem: "PyPI", name: "example-pkg" }, undefined), false);
  });
});

describe("triple", () => {
  it("reads only a plain x.y.z", () => {
    assert.deepEqual(triple("1.2.3"), [1, 2, 3]);
    assert.equal(triple("1.2.3rc1"), null);
    assert.equal(triple("2023.1"), null);
  });
});
