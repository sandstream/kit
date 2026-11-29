import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  stripComments,
  workflowTriggerLocations,
  workflowTriggers,
} from "./gha-workflow-triggers.js";

describe("workflowTriggers", () => {
  it("reads scalar, flow-list, block-mapping and block-list forms", () => {
    assert.deepEqual(workflowTriggers("on: push\n"), ["push"]);
    assert.deepEqual(workflowTriggers("on: [push, 'pull_request_target']\n"), [
      "push",
      "pull_request_target",
    ]);
    assert.deepEqual(
      workflowTriggers(
        "on:\n  pull_request_target:\n    types: [opened]\n  push:\n    branches: [main]\njobs: {}\n",
      ),
      ["pull_request_target", "push"],
    );
    assert.deepEqual(
      workflowTriggers(
        "on: { pull_request_target: { types: [opened, 'synchronize'] }, 'push': null }\n",
      ),
      ["pull_request_target", "push"],
    );
    assert.deepEqual(workflowTriggers('"on":\n  - push\n  - workflow_run\n'), [
      "push",
      "workflow_run",
    ]);
  });
  it("ignores a commented-out trigger and a file with no on:", () => {
    assert.deepEqual(workflowTriggers("on:\n  # pull_request_target:\n  push:\n"), ["push"]);
    assert.deepEqual(workflowTriggers("jobs: {}\n"), []);
  });

  it("preserves the physical positions of declared triggers after comments", () => {
    const yaml = [
      "# A workflow fixture",
      '"on" :',
      "  # merge_group:",
      "  push:",
      "    branches: [pull_request]",
      "  pull_request:",
      "jobs: {}",
    ].join("\r\n");
    assert.deepEqual(workflowTriggerLocations(yaml), [
      { event: "push", line: 4 },
      { event: "pull_request", line: 6 },
    ]);
  });
});

describe("stripComments", () => {
  it("drops # comments but keeps a # inside quotes or a value", () => {
    assert.equal(stripComments("run: echo hi # note"), "run: echo hi");
    assert.equal(stripComments("# whole line"), "");
    assert.equal(stripComments('run: echo "a # b"'), 'run: echo "a # b"');
    assert.equal(stripComments("url: https://x.test/a#frag"), "url: https://x.test/a#frag");
  });
});
