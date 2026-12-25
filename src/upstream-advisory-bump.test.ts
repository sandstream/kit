/** The daily advisory check on the pinned scanners, offline: OSV and the release feeds are tables. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { OsvVuln } from "./osv-first-fixed.js";
import type { WaivableEntry } from "./scanner-pin-waiver.js";
import {
  planAdvisoryBumps,
  renderAdvisories,
  withAdvisoryBumps,
} from "./upstream-advisory-bump.js";
import { renderFragment, renderSummary } from "./upstream-bump.js";
import type { WatchResult } from "./upstream-watch.js";

const NOW = Date.parse("2026-12-20T05:23:00Z");
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();
const A = "GHSA-3r74-v83p-f4f4";
const B = "GHSA-4r74-v83p-f4f4";

const row = (tool: string, pinned: string): WaivableEntry => ({
  ...{ id: `scanner/${tool}`, owner: ".kit.toml", pinned },
  source: { kind: "pypi", package: tool },
});

const advisory = (id: string, fixed: string, name = "semgrep"): OsvVuln => ({
  id,
  affected: [
    {
      package: { name },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }],
    },
  ],
});

/** Plan one pin at 1.2.0 with releases by age in days, and OSV's answer per version. */
function plan(
  ages: Record<string, number>,
  osv: Record<string, OsvVuln[] | null>,
  entry = row("semgrep", "1.2.0"),
) {
  const published = Object.fromEntries(Object.entries(ages).map(([v, d]) => [v, ago(d)]));
  const result: WatchResult = {
    ...{ id: entry.id, owner: entry.owner, state: "changed", detail: "" },
    observed: { dead: [], notes: [], published },
  };
  const query = (_: unknown, version: string) => Promise.resolve(osv[version] ?? null);
  return planAdvisoryBumps({ entries: [entry], results: [result], limit: 14, now: NOW, query });
}

describe("planAdvisoryBumps", () => {
  it("proposes the first fix inside the cooling period, not the newest release", async () => {
    const osv = { "1.2.0": [advisory(A, "1.2.1")], "1.2.1": [] };
    const { bumps, rows } = await plan({ "1.2.0": 40, "1.2.1": 2, "1.2.2": 1 }, osv);
    assert.deepEqual(
      bumps.map((b) => [b.id, b.from, b.to, b.publishedAt, b.fixes]),
      [["scanner/semgrep", "1.2.0", "1.2.1", ago(2), [A]]],
    );
    assert.deepEqual([rows[0].pinned, rows[0].advisories], ["1.2.0", [A]]);
  });

  it("takes the earlier fix when two advisories are fixed in two releases", async () => {
    const [first, second] = [advisory(A, "1.2.1"), advisory(B, "1.2.2")];
    const osv = { "1.2.0": [second, first], "1.2.1": [second], "1.2.2": [] };
    const { bumps } = await plan({ "1.2.0": 40, "1.2.1": 3, "1.2.2": 1 }, osv);
    assert.deepEqual([bumps[0]?.to, bumps[0]?.fixes], ["1.2.1", [A]]);
  });

  it("proposes nothing, and says why, when no waiver may let the fix in", async () => {
    const outcome = async (...args: Parameters<typeof plan>) => {
      const { bumps, rows } = await plan(...args);
      assert.deepEqual(bumps, []);
      return rows[0].outcome;
    };
    const vulnerable = { "1.2.0": [advisory(A, "1.2.1")] };
    const ages = { "1.2.0": 40, "1.2.1": 2 };
    assert.match(await outcome({ "1.2.0": 40 }, vulnerable), /no release in the feed/);
    assert.match(await outcome({}, vulnerable), /feed could not be read/);
    assert.match(await outcome({ ...ages, "1.2.1": 20 }, vulnerable), /outside the cooling period/);
    // OSV fails on the second question: no waiver, so the pin stays held.
    assert.match(await outcome(ages, vulnerable), /held by the cooling period: OSV could not/);
    const major = { "1.2.0": [advisory(A, "2.0.0")], "2.0.0": [] };
    assert.match(
      await outcome({ "1.2.0": 40, "2.0.0": 2 }, major),
      /major step and needs a person/,
    );
    const lizard = { "1.2.0": [advisory(A, "1.2.1", "lizard")], "1.2.1": [] };
    assert.match(await outcome(ages, lizard, row("lizard", "1.2.0")), /needs a person: .*lizard/);
  });

  it("reports a pin it could not check instead of calling it clean", async () => {
    const failed = await plan({ "1.2.0": 40 }, {});
    assert.deepEqual(failed.rows, []);
    assert.match(renderAdvisories(failed), /Not checked:\n\n- `scanner\/semgrep`: OSV could not/);
    const scc = {
      ...row("scc", "4.1.0"),
      source: { kind: "github-release", repo: "o/scc" } as const,
    };
    assert.match((await plan({}, {}, scc)).unchecked[0].reason, /no OSV package is known/);
    assert.doesNotMatch(renderAdvisories(await plan({}, { "1.2.0": [] })), /Not checked/);
  });

  it("puts the waived fix before the row's ordinary bump, and names the advisory in the text", async () => {
    const osv = { "1.2.0": [advisory(A, "1.2.1")], "1.2.1": [] };
    const { bumps } = await plan({ "1.2.0": 40, "1.2.1": 2 }, osv);
    const [other, same] = ["scanner/jscpd", "scanner/semgrep"].map((id) => ({ ...bumps[0], id }));
    const planned = { bumps: [same, other], skipped: [{ id: "scanner/semgrep", reason: "held" }] };
    const merged = withAdvisoryBumps(planned, bumps);
    assert.deepEqual(merged, { bumps: [bumps[0], other], skipped: [] });
    for (const text of [renderFragment(bumps, 14, "2026-12-20"), renderSummary(bumps, [], 14, "d")])
      assert.match(text, new RegExp(`first fix of ${A}, let through by an OSV waiver`));
  });
});
