import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkStandards, type ComplexityFinding, type GeneralScan } from "./check-standards.js";
import { countCommits, rankHotspots } from "./standards-hotspots.js";

const LIMITS = { maxComplexity: 15, maxFunctionLines: 80 };
const body = (file: string, ccn: number, length = 10): ComplexityFinding => ({
  file,
  fn: `f${ccn}`,
  ccn,
  length,
});

describe("hotspots", () => {
  it("puts the hard file that changes often before the harder one that rests", () => {
    const found = [
      body("often.ts", 16),
      body("rare.ts", 30, 90),
      body("rare.ts", 40),
      body("ok.ts", 3),
    ];
    const commits = new Map([
      ["often.ts", 60],
      ["rare.ts", 3],
      ["ok.ts", 99],
    ]);
    const spots = rankHotspots([...found, body("once.ts", 40)], commits.set("once.ts", 1), LIMITS);
    assert.deepEqual(
      spots.map((s) => [s.file, s.commits, s.weight, s.worst.ccn]),
      [
        ["often.ts", 60, 4, 16],
        ["rare.ts", 3, 22, 40],
      ],
    );
  });

  it("counts a file once per commit and leaves bulk commits out", () => {
    const bulk = Array.from({ length: 51 }, (_, i) => `f${i}.ts`).join("\n");
    assert.deepEqual(
      [...countCommits(`\0\na.ts\nb.ts\n\0\na.ts\na.ts\n\0\n${bulk}\n`)],
      [
        ["a.ts", 2],
        ["b.ts", 1],
      ],
    );
  });

  it("is a row that fails nothing, without test files, and says a shallow clone", async () => {
    const none = { didNotRun: false };
    const scan: GeneralScan = {
      complexity: { ...none, findings: [body("/p/a.ts", 20), body("/p/a.test.ts", 50)] },
      duplication: { ...none, report: { percentage: 0, pairs: [] } },
      size: { ...none, findings: [] },
    };
    const commits = new Map([
      ["a.ts", 4],
      ["a.test.ts", 9],
    ]);
    const run = async (history?: { commits: Map<string, number>; shallow: boolean }) =>
      (await checkStandards({ cwd: "/p", enforce: true, scan, history })).find(
        (r) => r.name === "hotspots",
      );
    const row = await run({ commits, shallow: true });
    assert.equal(row?.status, "skip");
    assert.deepEqual(row?.files, ["a.ts: 4 commits; worst: f20 (CCN 20)"]);
    assert.match(row?.detail ?? "", /^1 file\(s\).*not a gate.*Shallow clone/);
    assert.equal(await run({ commits: new Map(), shallow: false }), undefined);
    assert.equal(await run(), undefined);
  });
});
