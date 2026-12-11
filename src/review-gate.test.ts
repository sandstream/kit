/**
 * src/review-gate.ts: the review gate's pure decision, mapped onto five verdicts. How check runs
 * are read is pinned by src/agent-review-gate.test.ts on the script and held equal to it by
 * src/review-gate-parity.test.ts, so it is not repeated here.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  decideGate,
  mainCheckNames,
  mainInFlight,
  mainRed,
  MAX_CHANGED_LINES,
  requiredContexts,
  VERDICT_EXIT,
} from "./review-gate.js";

const green = { state: "green" as const, failed: [], total: 5 };
const base = { checks: green, protectedPaths: [], changedLines: 10, truncated: false };

describe("review gate: verdicts", () => {
  it("approves only when every gate passed, with no reason", () => {
    assert.deepEqual(decideGate(base), { verdict: "approve", reasons: [] });
  });

  it("routes a protected path, a wide module or an oversized change to the owner", () => {
    const prot = decideGate({
      ...base,
      protectedPaths: [{ path: ".github/x.yml", classes: ["github"] }],
    });
    assert.equal(prot.verdict, "owner");
    assert.match(prot.reasons[0]!.text, /protected paths \(github\).*`\.github\/x\.yml`/);
    const wide = decideGate({ ...base, widePaths: [{ path: "src/config.ts", importers: 132 }] });
    assert.equal(wide.verdict, "owner");
    assert.match(wide.reasons[0]!.text, /`src\/config\.ts` \(132 importers\)/);
    assert.equal(decideGate({ ...base, changedLines: MAX_CHANGED_LINES + 1 }).verdict, "owner");
    assert.equal(decideGate({ ...base, changedLines: MAX_CHANGED_LINES }).verdict, "approve");
  });

  it("holds on failed checks or a red main, even when the owner is also needed", () => {
    const failed = { state: "failed" as const, failed: ["CI"], total: 3 };
    const d = decideGate({ ...base, checks: failed, changedLines: MAX_CHANGED_LINES + 1 });
    assert.equal(d.verdict, "hold");
    assert.deepEqual(
      d.reasons.map((r) => r.verdict),
      ["hold", "owner"],
    );
    const red = decideGate({ ...base, main: { sha: "c".repeat(40), red: ["build-and-test"] } });
    assert.equal(red.verdict, "hold");
    assert.match(red.reasons[0]!.text, /red at `cccccccccccc` \(build-and-test failed\)/);
    assert.equal(
      decideGate({ ...base, main: { sha: "c".repeat(40), red: [] } }).verdict,
      "approve",
    );
  });

  it("waits while checks run, and never approves on a read error or a truncated list", () => {
    const pending = decideGate({ ...base, checks: { state: "pending", failed: [], total: 0 } });
    assert.equal(pending.verdict, "pending");
    assert.match(pending.reasons[0]!.text, /no check has reported/);
    assert.equal(decideGate({ ...base, truncated: true }).verdict, "incomplete");
    const unread = decideGate({
      ...base,
      checks: { state: "pending", failed: [], total: 2 },
      unread: ["x"],
    });
    assert.equal(unread.verdict, "incomplete");
  });

  it("gives each verdict its own exit code, and 0 only to approve", () => {
    const codes = Object.values(VERDICT_EXIT);
    assert.equal(new Set(codes).size, codes.length);
    assert.equal(VERDICT_EXIT.approve, 0);
    assert.ok(!codes.includes(1) && !codes.includes(2), "1 is a generic failure, 2 a usage error");
  });
});

const run = (name: string, conclusion: string | null, status = "completed") => ({
  name,
  status,
  conclusion,
  started_at: "1",
});
const C = "c".repeat(40);

describe("review gate: every required check on main, behind and in flight", () => {
  it("holds on a red Security gate on main, not only on build-and-test", () => {
    const runs = [run("Security gate", "failure"), run("build-and-test", "success")];
    assert.deepEqual(mainRed(runs), ["Security gate"]);
    const d = decideGate({ ...base, main: { sha: C, red: mainRed(runs) } });
    assert.equal(d.verdict, "hold");
    assert.match(d.reasons[0]!.text, /\(Security gate failed\)/);
  });

  it("adds every check the branch rules require to the checks the hold reads", () => {
    const rules = [
      { type: "pull_request", parameters: {} },
      {
        type: "required_status_checks",
        parameters: { required_status_checks: [{ context: "windows-native" }, { context: 7 }] },
      },
    ];
    const names = mainCheckNames(requiredContexts(rules));
    assert.deepEqual(names, ["Security gate", "build-and-test", "windows-native"]);
    assert.deepEqual(mainRed([run("windows-native", "failure")], names), ["windows-native"]);
    assert.deepEqual(
      mainRed([run("Lint", "failure")], names),
      [],
      "an unrequired check is not read",
    );
  });

  it("names the required checks still running on main's head", () => {
    const runs = [run("build-and-test", null, "in_progress"), run("Security gate", "success")];
    assert.deepEqual(mainInFlight(runs), ["build-and-test"]);
    assert.deepEqual(mainInFlight([run("Lint", null, "queued")]), []);
  });

  it("reports behind and in flight without a verdict while [review] max_behind is unset", () => {
    const main = { sha: C, red: [], inFlight: ["build-and-test"] };
    assert.equal(decideGate({ ...base, main, behind: 40 }).verdict, "approve");
  });

  it("holds over max_behind, and while main's CI runs on commits the head lacks", () => {
    const over = decideGate({ ...base, behind: 6, maxBehind: 5 });
    assert.equal(over.verdict, "hold");
    assert.match(
      over.reasons[0]!.text,
      /6 commits behind the default branch, over \[review\] max_behind = 5/,
    );
    assert.equal(decideGate({ ...base, behind: 5, maxBehind: 5 }).verdict, "approve");
    const main = { sha: C, red: [], inFlight: ["Security gate"] };
    const flying = decideGate({ ...base, main, behind: 2, maxBehind: 5 });
    assert.equal(flying.verdict, "hold");
    assert.match(
      flying.reasons[0]!.text,
      /still running at `cccccccccccc` \(Security gate\) and the head is 2 commits behind/,
    );
    assert.equal(
      decideGate({ ...base, main, behind: 0, maxBehind: 5 }).verdict,
      "approve",
      "tested on main's head",
    );
  });
});
