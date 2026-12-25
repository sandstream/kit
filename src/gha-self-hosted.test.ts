/** A self-hosted runner that runs a pull request's code. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditWorkflow } from "./gha-audit.js";

const wf = (on: string, runsOn: string, extra = "", step = "      - run: npm test\n") =>
  `on: ${on}\njobs:\n  test:\n${extra}    runs-on: ${runsOn}\n    steps:\n${step}`;
const rows = (text: string) =>
  auditWorkflow(text, "wf.yml")
    .filter((r) => r.name.startsWith("self-hosted runner"))
    .map((r) => [r.severity, r.detail.split(": ")[0]]);

describe("gha-audit: self-hosted runner on pull-request code", () => {
  it("flags each way to name the runner", () => {
    const block = "\n      - self-hosted\n      - x64";
    for (const label of [
      "self-hosted",
      "[self-hosted, linux]",
      block,
      "\n      labels: self-hosted",
    ])
      assert.deepEqual(rows(wf("pull_request", label)), [["medium", "wf.yml:4"]], label);
    const head = "      - run: gh pr checkout 1\n";
    assert.equal(rows(wf("pull_request_target", "self-hosted", "", head)).length, 1);
  });

  it("does not flag a hosted runner, a push run, forks kept out, or no pull-request code", () => {
    const only = (cond: string) => wf("pull_request", "self-hosted", `    if: ${cond}\n`);
    const same = "github.event.pull_request.head.repo.full_name == github.repository";
    const clean = [
      wf("pull_request", "ubuntu-latest"),
      wf("pull_request", "ubuntu-latest", "", "      - run: echo self-hosted\n"),
      wf("push", "self-hosted"),
      wf("pull_request_target", "self-hosted"),
      only(same),
    ];
    for (const text of clean) assert.deepEqual(rows(text), [], text);
    assert.equal(rows(only(`${same} || github.actor == 'x'`)).length, 1, "one side lets forks in");
  });
});
