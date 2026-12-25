import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { neverFailedChecks, neverFailedLines } from "./ci-never-failed.js";

const BASE = "https://api.github.com/repos/o/r";
const check = (name: string, conclusion = "success", slug = "github-actions") => ({
  name,
  conclusion,
  app: { slug },
});

/** GitHub with `failed` failed runs, whose jobs are `jobs`. */
function github(failed: number, jobs: unknown[]) {
  const asked: string[] = [];
  const read = async (url: string) => {
    asked.push(url);
    const { pathname, searchParams } = new URL(url);
    if (searchParams.get("event") === "pull_request")
      return { workflow_runs: [{ head_sha: "a".repeat(40) }] };
    if (pathname.endsWith("/check-runs"))
      return {
        check_runs: [
          check("build"),
          check("lint"),
          check("nightly", "skipped"),
          check("other app", "success", "socket"),
        ],
      };
    if (pathname.endsWith("/jobs")) return { jobs };
    const from = (Number(searchParams.get("page")) - 1) * 30;
    const left = Math.max(0, Math.min(30, failed - from));
    return {
      workflow_runs: Array.from({ length: left }, (_, i) => ({
        id: from + i,
        created_at: `2026-12-${String(1 + ((from + i) % 9)).padStart(2, "0")}T00:00:00Z`,
      })),
    };
  };
  return { read, asked };
}

describe("neverFailedChecks", () => {
  it("lists the checks no failed run names, and marks the skipped ones", async () => {
    const { read, asked } = github(45, [
      { name: "build", conclusion: "failure" },
      { name: "lint", conclusion: "success" },
    ]);
    const found = await neverFailedChecks(BASE, read, 40);
    assert.deepEqual(found, {
      runs: 40,
      from: "2026-12-01",
      to: "2026-12-09",
      checks: 3,
      neverFailed: ["lint", "nightly"],
      skipped: ["nightly"],
    });
    assert.equal(asked.filter((url) => url.includes("/jobs")).length, 40);
    const text = neverFailedLines(found).join("\n");
    assert.match(text, /^2 of 3 checks did not fail in the last 40 failed runs/);
    assert.match(text, /nightly \(skipped on the newest one\)/);
    assert.match(text, /Not a verdict/);
  });

  it("counts a timeout as a failure", async () => {
    const { read } = github(1, [{ name: "lint", conclusion: "timed_out" }]);
    assert.deepEqual((await neverFailedChecks(BASE, read, 5)).neverFailed, ["build", "nightly"]);
  });

  it("says nothing without a failed run, and throws on a missing answer", async () => {
    const none = await neverFailedChecks(BASE, github(0, []).read, 5);
    assert.deepEqual(neverFailedLines(none), [
      "No failed workflow run to compare with, so nothing can be said.",
    ]);
    await assert.rejects(
      neverFailedChecks(BASE, async () => null, 5),
      /did not answer/,
    );
    await assert.rejects(
      neverFailedChecks(BASE, async () => ({ workflow_runs: [] }), 5),
      /no pull request has run a workflow/,
    );
  });
});
