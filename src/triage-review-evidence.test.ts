import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AirGapView, RegistryDoc } from "./triage-cooling.js";
import { probe, rowIdentity, type Identity, type ReviewDeps } from "./triage-review-evidence.js";

const OPEN: AirGapView = { enabled: false, mirrors: {} };
const ASSET = "https://github.com/o/r/releases/download/v2/tool.tgz";

function withDoc(doc: RegistryDoc | null): ReviewDeps {
  return {
    env: {},
    now: () => 0,
    getJson: async () => null,
    airGap: async () => OPEN,
    getDoc: async () => doc,
    postJson: async () => ({ vulns: [] }),
  };
}

describe("rowIdentity names the exact release a receipt passed, or why it cannot", () => {
  it("reads the version from the receipt, the triaged spec, or an exact target", () => {
    const ids = [
      rowIdentity({ type: "npm", target: "@a/b", triagedSpec: "@a/b@1.2.3" }),
      rowIdentity({ type: "npm", target: "c", version: "4.0.0" }),
      rowIdentity({ type: "pip", target: "requests==2.32.3" }),
    ] as Identity[];
    assert.deepEqual(
      ids.map((i) => [i.ecosystem, i.name, i.version]),
      [
        ["npm", "@a/b", "1.2.3"],
        ["npm", "c", "4.0.0"],
        ["pip", "requests", "2.32.3"],
      ],
    );
    const release = rowIdentity({ type: "release", target: ASSET }) as Identity;
    assert.deepEqual([release.name, release.version, release.asset], ["o/r", "v2", "tool.tgz"]);
  });

  it("gives a reason for a range, a latest URL, a skill and a type it does not re-query", () => {
    const reasons = [
      rowIdentity({ type: "npm", target: "d", triagedSpec: "d@^1" }),
      rowIdentity({ type: "release", target: "https://github.com/o/r/releases/latest/download/x" }),
      rowIdentity({ type: "skill", target: "./s" }),
      rowIdentity({ type: "docker", target: "nginx" }),
    ];
    assert.ok(reasons.every((r) => typeof r === "string"));
    assert.match(String(reasons[1]), /names no tag/);
    assert.match(String(reasons[3]), /does not re-query docker/);
  });
});

describe("probe on a GitHub release asset", () => {
  const id = rowIdentity({ type: "release", target: ASSET }) as Identity;

  it("finds an asset removed from a release that is still there", async () => {
    const found = await probe(id, withDoc({ status: 200, body: { assets: [] } }), OPEN);
    assert.equal(found.evidence[0]?.detail, "asset removed from the release");
  });

  it("reports a release marked pre-release now as a gap, and a 403 as a gap, never clean", async () => {
    const pre = { status: 200, body: { prerelease: true, assets: [{ name: "tool.tgz" }] } };
    assert.match((await probe(id, withDoc(pre), OPEN)).gaps[0]!, /pre-release now/);
    const denied = await probe(id, withDoc({ status: 403, body: null }), OPEN);
    assert.deepEqual(
      [denied.evidence.length, denied.gaps],
      [0, ["the registry answered HTTP 403"]],
    );
  });
});
