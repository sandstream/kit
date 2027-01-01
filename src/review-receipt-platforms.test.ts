/** What the receipt says was not checked: every case here was missing or wrong before the fix. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  issueGateProbe,
  readGateProbeRecords,
  recordGateProbeDidNotFire,
  recordGateProbeRefusal,
} from "./gate-probe.js";
import { buildNotCheckedList, type NotCheckedFactsInput } from "./review-receipt-not-checked.js";
import { platformCoverage, readCiJobs } from "./review-receipt-platforms.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const T0 = Date.parse("2027-01-01T12:00:00.000Z");
const check = (name: string, conclusion = "SUCCESS") => ({
  name,
  status: "COMPLETED",
  conclusion,
  url: "",
});

function withWorkflow<T>(jobs: string, run: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), "kit-platforms-"));
  try {
    mkdirSync(join(root, ".github", "workflows"), { recursive: true });
    writeFileSync(join(root, ".github", "workflows", "ci.yml"), `on: pull_request\njobs:\n${jobs}`);
    return run(root);
  } finally {
    rmTemp(root);
  }
}

const coverage = (jobs: string, ...checks: Array<{ name: string; conclusion: string }>) =>
  withWorkflow(jobs, (root) => platformCoverage(checks, readCiJobs(root)!));

/** The details of one category, for facts that are otherwise clean. */
function details(category: string, facts: Partial<NotCheckedFactsInput>): string[] {
  const clean = { checks: [check("build")], localChecks: [], ciJobs: [], gateProofs: null };
  return buildNotCheckedList({ ...clean, reviews: [], ...facts })
    .filter((item) => item.category === category)
    .map((item) => `${item.kind}: ${item.detail}`);
}

describe("platformCoverage", () => {
  it("reads the platform from the job, whatever the job is called", () => {
    const jobs =
      "  build:\n    runs-on: ubuntu-latest # not windows\n" +
      '  win:\n    name: "native"\n    runs-on: windows-latest\n' +
      "  all-windows:\n    name: windows-required\n    runs-on: ubuntu-latest\n";
    assert.deepEqual(coverage(jobs, check("build"), check("native")).missing, []);
    // A Linux job with "windows" in its name is not a Windows run.
    assert.deepEqual(coverage(jobs, check("windows-required")).missing, ["win32"]);
  });

  it("finds every platform of a matrix, and the one a check ran on", () => {
    const jobs =
      "  test:\n    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-latest, windows-latest]\n" +
      "    runs-on: ${{ matrix.os }}\n";
    const seen = coverage(jobs, check("test (ubuntu-latest)"), check("ci / test (macos-latest)"));
    assert.deepEqual(seen, { missing: ["win32"], uncertain: [], unreadable: [] });
  });

  it("says so when the names do not settle which platform ran", () => {
    const jobs =
      "  test:\n    name: shard ${{ matrix.n }}\n    strategy:\n      matrix:\n        include:\n" +
      "          - { n: 1, os: ubuntu-latest }\n          - { n: 2, os: windows-latest }\n" +
      "    runs-on: ${{ matrix.os }}\n";
    const seen = coverage(jobs, check("shard 1"));
    assert.deepEqual(seen, { missing: [], uncertain: ["linux", "win32"], unreadable: [] });
  });

  it("names a job whose platform the workflow does not state", () => {
    const jobs = "  deploy:\n    runs-on: ${{ inputs.runner }}\n";
    assert.deepEqual(coverage(jobs, check("deploy")).unreadable, ["deploy"]);
    const local = "  call:\n    uses: ./.github/workflows/other.yml\n";
    assert.deepEqual(coverage(local, check("call / x")).unreadable, []);
  });

  it("does not count a cancelled or timed-out job as a platform that ran", () => {
    const jobs = "  mac:\n    runs-on: macos-15\n";
    for (const end of ["CANCELLED", "TIMED_OUT", "STARTUP_FAILURE", ""]) {
      assert.deepEqual(coverage(jobs, check("mac", end)).missing, ["darwin"], end);
    }
  });
});

describe("buildNotCheckedList: what it used to leave out", () => {
  it("lists CI checks that ended without a verdict", () => {
    const checks = [check("a", "CANCELLED"), check("b", "TIMED_OUT"), check("c", "FAILURE")];
    const found = details("skipped-checks", { checks }).join("\n");
    assert.match(found, /"a".*CANCELLED[\s\S]*"b".*TIMED_OUT/);
    assert.doesNotMatch(found, /"c"/);
  });

  it("does not count an approval its author withdrew", () => {
    const by = (author: string, ...states: string[]) => states.map((state) => ({ author, state }));
    const missing = (reviews: NotCheckedFactsInput["reviews"]) =>
      details("no-human-review", { reviews, prAuthor: "alice" }).length;
    assert.equal(missing(by("bob", "APPROVED", "CHANGES_REQUESTED")), 1);
    assert.equal(missing(by("bob", "APPROVED", "DISMISSED")), 1);
    assert.equal(missing(by("bob", "CHANGES_REQUESTED", "APPROVED", "COMMENTED")), 0);
    assert.equal(missing([...by("bob", "APPROVED"), ...by("eve", "CHANGES_REQUESTED")]), 0);
  });

  it("judges the gate per agent, as `kit gate-test status` does", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-nc-agents-"));
    try {
      const file = join(dir, "proofs.jsonl");
      const at = { file, cwd: dir, home: dir, env: {}, kitVersion: "7.16.0", nowMs: T0 };
      recordGateProbeDidNotFire(issueGateProbe(at).code, { ...at, payload: { turn_id: "t" } });
      const claude = { hook_event_name: "PreToolUse", permission_mode: "default" };
      recordGateProbeRefusal(issueGateProbe(at).code, { ...at, nowMs: T0 + 1, payload: claude });
      const gateProofs = readGateProbeRecords(file);
      const here = { gateProofs, folder: dir, home: dir, env: {}, kitVersion: "7.16.0" };
      const found = details("gate-without-fresh-proof", { ...here, nowMs: T0 + 1000 });
      assert.equal(found.length, 1);
      assert.match(found[0]!, /^gap: codex .*did not fire/);
    } finally {
      rmTemp(dir);
    }
  });
});
