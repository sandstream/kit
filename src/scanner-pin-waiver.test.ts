import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { firstFixedAbove, type OsvVuln } from "./osv-first-fixed.js";
import {
  deriveWaiver,
  osvPackage,
  osvQuery,
  previousPin,
  recordWaivers,
  waiverProblem,
  type OsvQuery,
  type WaivableEntry,
} from "./scanner-pin-waiver.js";

const GHSA = "GHSA-3r74-v83p-f4f4";
const NOW = Date.parse("2026-12-10T00:00:00Z");

const semgrep = (pinned = "1.190.0"): WaivableEntry => ({
  id: "scanner/semgrep",
  owner: ".github/workflows/security.yml",
  pinned,
  source: { kind: "pypi", package: "semgrep" },
});

/** An OSV record as OSV files a PyPI advisory: an ECOSYSTEM range. */
const advisory = (id: string, fixed: string, name = "Semgrep"): OsvVuln => ({
  id,
  affected: [
    {
      package: { name },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }],
    },
  ],
});

/** OSV as a table of version → records; a missing version is a failed lookup. */
function osvFrom(table: Record<string, OsvVuln[] | null>): OsvQuery {
  return (_pkg, version) => Promise.resolve(table[version] ?? null);
}

const VERSIONS = ["1.186.0", "1.188.0", "1.190.0", "1.191.0"];

function derive(pinned: string, table: Record<string, OsvVuln[] | null>, previous = "1.186.0") {
  return deriveWaiver({
    entry: semgrep(pinned),
    previous,
    versions: VERSIONS,
    query: osvFrom(table),
    now: NOW,
  });
}

describe("osvPackage", () => {
  const release = (osv?: WaivableEntry["osv"]): WaivableEntry => ({
    id: "scanner/trufflehog",
    owner: ".kit.toml",
    pinned: "3.100.0",
    source: { kind: "github-release", repo: "trufflesecurity/trufflehog" },
    osv,
  });

  it("files PyPI and npm rows under their package, a release row only under its own Go module", () => {
    assert.deepEqual(osvPackage(semgrep()), { ecosystem: "PyPI", name: "semgrep" });
    const go = (pkg: string) => release({ ecosystem: "Go", package: pkg });
    const v3 = "github.com/trufflesecurity/trufflehog/v3";
    assert.deepEqual(osvPackage(go(v3)), { ecosystem: "Go", name: v3 });
    assert.ok(osvPackage(go("github.com/trufflesecurity/trufflehog")));
    assert.equal(osvPackage(release()), null);
    assert.equal(osvPackage(go("github.com/someone/else")), null);
    assert.equal(osvPackage(go("github.com/trufflesecurity/trufflehogx")), null);
  });
});

describe("deriveWaiver: only OSV, only the first fixed release", () => {
  it("waives the first release that fixes an advisory against the previous pin", async () => {
    const result = await derive("1.188.0", {
      "1.186.0": [advisory(GHSA, "1.187.0")],
      "1.188.0": [],
    });
    assert.deepEqual(result, {
      waiver: {
        fixes: [GHSA],
        previous: "1.186.0",
        source: "OSV",
        checked: new Date(NOW).toISOString(),
      },
    });
    if ("waiver" in result)
      assert.equal(
        waiverProblem(semgrep("1.188.0"), result.waiver, "2026-12-01T00:00:00Z", NOW),
        null,
      );
  });

  it("does not waive a newer release than the first fixed one", async () => {
    const result = await derive("1.190.0", {
      "1.186.0": [advisory(GHSA, "1.187.0")],
      "1.190.0": [],
    });
    assert.deepEqual(result, { none: `the first release that fixes ${GHSA} is 1.188.0` });
  });

  it("creates nothing when OSV cannot be asked, for either version (fail closed)", async () => {
    const fixed = { "1.186.0": [advisory(GHSA, "1.188.0")] };
    assert.ok("none" in (await derive("1.188.0", fixed)));
    assert.ok("none" in (await derive("1.188.0", { "1.188.0": [] })));
  });

  it("creates nothing without an advisory the pin fixes, or with one that names no fix", async () => {
    const still = {
      "1.186.0": [advisory(GHSA, "1.191.0")],
      "1.188.0": [advisory(GHSA, "1.191.0")],
    };
    assert.ok("none" in (await derive("1.188.0", still)));
    const open: OsvVuln = {
      id: GHSA,
      affected: [
        {
          package: { name: "semgrep" },
          ranges: [
            { type: "ECOSYSTEM", events: [{ introduced: "0" }, { last_affected: "1.186.0" }] },
          ],
        },
      ],
    };
    assert.deepEqual(await derive("1.188.0", { "1.186.0": [open], "1.188.0": [] }), {
      none: `${GHSA} names no fixed version`,
    });
  });

  it("refuses a malformed advisory id, a pin that is not newer, and another package's advisory", async () => {
    const odd = { "1.186.0": [advisory("NOTE-1", "1.188.0")], "1.188.0": [] };
    assert.ok("none" in (await derive("1.188.0", odd)));
    assert.ok("none" in (await derive("1.186.0", {}, "1.188.0")));
    const other = { "1.186.0": [advisory(GHSA, "1.188.0", "other")], "1.188.0": [] };
    assert.deepEqual(await derive("1.188.0", other), { none: `${GHSA} names no fixed version` });
  });

  it("reads a range only where the previous pin is inside it", () => {
    const later: OsvVuln = {
      id: GHSA,
      affected: [
        {
          package: { name: "semgrep" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "1.187.0" }, { fixed: "1.188.0" }] }],
        },
      ],
    };
    assert.equal(firstFixedAbove(later, { ecosystem: "PyPI", name: "semgrep" }, [1, 186, 0]), null);
  });
});

describe("osvQuery", () => {
  it("posts the package and version to OSV and reads only a well-formed answer", async () => {
    const calls: unknown[] = [];
    const answer = (value: unknown) =>
      osvQuery((url, body) => {
        calls.push([url, body]);
        return Promise.resolve(value);
      });
    const pkg = { ecosystem: "PyPI" as const, name: "semgrep" };
    assert.deepEqual(await answer({})(pkg, "1.0.0"), []);
    assert.deepEqual(calls[0], [
      "https://api.osv.dev/v1/query",
      { package: { name: "semgrep", ecosystem: "PyPI" }, version: "1.0.0" },
    ]);
    assert.equal(await answer(null)(pkg, "1.0.0"), null);
    assert.equal(await answer({ vulns: "many" })(pkg, "1.0.0"), null);
    assert.equal(await answer({ vulns: [], next_page_token: "t" })(pkg, "1.0.0"), null);
    assert.deepEqual(await answer({ vulns: [{ id: GHSA }, { id: 7 }] })(pkg, "1.0.0"), [
      { id: GHSA },
    ]);
  });
});

describe("recordWaivers", () => {
  type Before = Parameters<typeof recordWaivers>[0]["before"];
  const before: Before = {
    published: { "scanner/semgrep@1.186.0": "2026-11-18T00:00:00Z" },
    waivers: {},
  };
  const table = { "1.186.0": [advisory(GHSA, "1.188.0")], "1.188.0": [] };

  function record(published: Record<string, string>, query: OsvQuery, prior = before) {
    return recordWaivers({
      entries: [semgrep("1.188.0")],
      before: prior,
      published,
      versions: () => VERSIONS,
      limit: 14,
      now: NOW,
      query,
    });
  }

  it("writes a waiver for a young first fix, and none for a cooled pin", async () => {
    const young = { "scanner/semgrep@1.188.0": "2026-12-08T00:00:00Z" };
    const { waivers, notes } = await record(young, osvFrom(table));
    assert.deepEqual(Object.keys(waivers), ["scanner/semgrep@1.188.0"]);
    assert.deepEqual(notes, []);
    const cooled = { "scanner/semgrep@1.188.0": "2026-11-01T00:00:00Z" };
    assert.deepEqual(await record(cooled, osvFrom(table)), { waivers: {}, notes: [] });
  });

  it("writes none, and says why, when OSV is down or no previous pin is known", async () => {
    const young = { "scanner/semgrep@1.188.0": "2026-12-08T00:00:00Z" };
    const down = await record(young, osvFrom({}));
    assert.deepEqual(down.waivers, {});
    assert.match(down.notes[0], /OSV could not be asked/);
    const none = await record(young, osvFrom(table), { published: young, waivers: {} });
    assert.match(none.notes[0], /no previous pin is recorded/);
  });
});

describe("previousPin", () => {
  it("takes a held waiver's previous, else the one other recorded pin of the row", () => {
    const w = { fixes: [GHSA], previous: "1.180.0", source: "OSV" as const, checked: "x" };
    assert.equal(
      previousPin("scanner/semgrep", "1.188.0", {}, { "scanner/semgrep@1.188.0": w }),
      "1.180.0",
    );
    const one = { "scanner/semgrep@1.186.0": "t", "scanner/lizard@1.0.0": "t" };
    assert.equal(previousPin("scanner/semgrep", "1.188.0", one, {}), "1.186.0");
    const two = { ...one, "scanner/semgrep@1.185.0": "t" };
    assert.equal(previousPin("scanner/semgrep", "1.188.0", two, {}), undefined);
  });
});
