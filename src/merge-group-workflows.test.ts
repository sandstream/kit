import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { workflowTriggers } from "./gha-workflow-triggers.js";
import { parseJobs } from "./gha-skip-gate.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (name: string): string =>
  readFileSync(resolve(root, ".github/workflows", name), "utf8");

/**
 * The workflows whose checks the `main` ruleset requires. Read on 2026-12-10 from
 * `GET /repos/sandstream/kit/rules/branches/main`: `build-and-test` (ci.yml) and `Security gate`
 * (security.yml), with `strict_required_status_checks_policy: false`. A merge queue waits for
 * every required check on the queued merge commit, so each of these must also run on
 * `merge_group`, or the queue never moves. A check added to the ruleset adds its workflow here.
 */
const REQUIRED_WORKFLOWS = ["ci.yml", "security.yml"];

describe("required workflows run on the merge queue", () => {
  for (const name of REQUIRED_WORKFLOWS) {
    it(`${name} lists merge_group`, () => {
      const text = read(name);
      assert.ok(
        workflowTriggers(text).includes("merge_group"),
        `${name} has no merge_group trigger`,
      );
      assert.match(text, /\n {2}merge_group:\n {4}types: \[checks_requested\]\n/);
    });

    it(`${name} never cancels a queued run for a newer one`, () => {
      // A merge-queue run shares no PR number; cancel-in-progress must stay limited to pull_request.
      const text = read(name);
      const cancel = /cancel-in-progress:\s*(.+)/.exec(text)?.[1]?.trim();
      if (cancel !== undefined)
        assert.equal(cancel, "${{ github.event_name == 'pull_request' }}", name);
    });
  }
});

describe("PR-only jobs skip on merge_group instead of failing", () => {
  const prOnly = "github.event_name == 'pull_request'";

  it("CI's test-growth job and hook-marker step stay PR-only", () => {
    const text = read("ci.yml");
    const growth = parseJobs(text).find((j) => j.id === "test-growth");
    assert.equal(growth?.cond.trim(), prOnly);
    assert.match(
      text,
      /- name: Report commits missing a local hook marker\n {8}if: github\.event_name == 'pull_request'\n/,
    );
  });

  it("every github.event.pull_request reference sits in a PR-only job or step, or a scope input", () => {
    // ci-scope.mjs fails closed (full matrix) on any event but pull_request, so empty PR shas on
    // merge_group are safe there; anywhere else a pull_request field would be empty on merge_group.
    const scopeInput = /PR_(BASE|HEAD): \$\{\{ github\.event\.pull_request\.(base|head)\.sha \}\}/;
    for (const name of REQUIRED_WORKFLOWS) {
      for (const job of parseJobs(read(name))) {
        if (job.cond.trim() === prOnly) continue;
        const lines = job.body.split("\n");
        lines.forEach((line, i) => {
          if (!line.includes("github.event.pull_request.")) return;
          const step = lines.slice(Math.max(0, i - 6), i + 1).join("\n");
          assert.ok(
            scopeInput.test(line) || step.includes(`if: ${prOnly}`),
            `${name} job ${job.id} reads github.event.pull_request outside a PR-only path: ${line.trim()}`,
          );
        });
      }
    }
  });
});
