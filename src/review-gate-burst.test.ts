/**
 * Replays the 2026-12-05 merge burst through the review gate (kit-research
 * prs-doubled-every-45-days-vs-kit, §2 "One read to the end"). Between 07:13:40 and 07:20:45 UTC
 * 17 pull requests merged. #1317 landed 10 commits behind main with green checks of its own, main
 * went red on its merge, and the next merges (10 to 17 behind each) landed while main's run for
 * #1317 was still going (#1318, #1319, #1321, #1322, #1324, #1325) or after main was already red
 * (#1323, #1326). Every pull request's own checks were green.
 *
 * The fixture keeps that shape: each merge's distance behind main, whether main's required CI was
 * still running on its head, and whether main was red. Where the note gives no number (#1320's
 * state of main, the exact distance of each merge inside 10 to 17), the fixture says so below.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { decideGate, type GateInput } from "./review-gate.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MAIN_SHA = "c".repeat(40);

interface Merge {
  pr: number;
  behind: number;
  inFlight: string[];
  red: string[];
}

const RUNNING = ["build-and-test"];
const RED = ["build-and-test"];

/** In merge order. Distances inside the note's 10–17 range are spread evenly; #1320's main is unknown, so neither red nor in flight. */
const BURST: Merge[] = [
  { pr: 1317, behind: 10, inFlight: [], red: [] },
  { pr: 1318, behind: 10, inFlight: RUNNING, red: [] },
  { pr: 1319, behind: 11, inFlight: RUNNING, red: [] },
  { pr: 1320, behind: 12, inFlight: [], red: [] },
  { pr: 1321, behind: 12, inFlight: RUNNING, red: [] },
  { pr: 1322, behind: 13, inFlight: RUNNING, red: [] },
  { pr: 1323, behind: 14, inFlight: [], red: RED },
  { pr: 1324, behind: 15, inFlight: RUNNING, red: [] },
  { pr: 1325, behind: 16, inFlight: RUNNING, red: [] },
  { pr: 1326, behind: 17, inFlight: [], red: RED },
];

const DURING_1317_RUN = [1318, 1319, 1321, 1322, 1324, 1325];
const AFTER_RED = [1323, 1326];

function input(m: Merge, maxBehind?: number): GateInput {
  return {
    checks: { state: "green", failed: [], total: 40 },
    protectedPaths: [],
    widePaths: [],
    changedLines: 120,
    truncated: false,
    main: { sha: MAIN_SHA, red: m.red, inFlight: m.inFlight },
    behind: m.behind,
    maxBehind,
  };
}

const held = (maxBehind?: number): number[] =>
  BURST.filter((m) => decideGate(input(m, maxBehind)).verdict === "hold").map((m) => m.pr);

describe("review gate replay: the 2026-12-05 burst", () => {
  it("without [review] max_behind, holds only the merges after main went red, as before", () => {
    assert.deepEqual(held(), AFTER_RED);
  });

  it("with max_behind above every distance, also holds the six merges made while main's run for #1317 was going", () => {
    assert.deepEqual(held(20), [...DURING_1317_RUN, ...AFTER_RED].sort());
    const reason = decideGate(input(BURST[1]!, 20)).reasons[0]!.text;
    assert.match(
      reason,
      /CI is still running at `cccccccccccc` \(build-and-test\) and the head is 10 commits behind/,
    );
  });

  it("with max_behind = 5, holds every merge of the burst, #1317 included", () => {
    assert.deepEqual(
      held(5),
      BURST.map((m) => m.pr),
    );
    const first = decideGate(input(BURST[0]!, 5)).reasons.map((r) => r.text);
    assert.deepEqual(first, [
      "the head is 10 commits behind the default branch, over [review] max_behind = 5: " +
        "update the branch so CI runs on what the merge would produce",
    ]);
  });

  it("the App's script decides the burst the same way", async () => {
    const script = (await import(
      pathToFileURL(join(REPO_ROOT, "scripts", "agent-review-gate.mjs")).href
    )) as { decide(i: GateInput & { sha: string; fileCount: number }): { event: string } };
    for (const max of [undefined, 5, 20]) {
      for (const m of BURST) {
        const app = script.decide({ ...input(m, max), sha: "a".repeat(40), fileCount: 3 });
        const cmd = decideGate(input(m, max));
        assert.equal(app.event === "APPROVE", cmd.verdict === "approve", `#${m.pr} max=${max}`);
      }
    }
  });
});
