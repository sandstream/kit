/** Compiled CLI coverage for shared command-wrapper boundaries. */
import { after, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decideBashGate } from "./install-gate.js";
import { repositoryGateFixture } from "./install-gate-repos-cli.test-support.js";
import {
  AMBIGUOUS_RUNNER_WRAPPERS,
  BENIGN_RUNNER_WRAPPERS,
  RUNNER_WRAPPERS,
} from "./install-gate-runner-wrappers.test-support.js";

const cli = repositoryGateFixture();
const cwd = mkdtempSync(join(tmpdir(), "kit-runner-wrappers-cli-"));
after(() => rmSync(cwd, { recursive: true, force: true }));

// One spawn of the compiled CLI costs about half a second, and 119 of them ran this file into the
// 180 s per-file test timeout on loaded CI shards. These rows still go through `kit gate-bash`
// (stdin payload, exit code, stderr). Every other row is gated in-process by `decideBashGate`, the
// decision `kit gate-bash` makes for each command, with the same triage fixture and assertions;
// `gate` holds that mirror to the CLI on every spawned row.
const COMPOSITE = RUNNER_WRAPPERS[RUNNER_WRAPPERS.length - 1];
const CLI_ROWS = new Set([
  `npm exec --package=skills -- ${COMPOSITE} skills add https://foreign.example/owner/repo`,
  `npm exec --package=skills -- ${COMPOSITE} skills add https://github.com/owner/repo`,
  `npm exec --package=skills -- ${AMBIGUOUS_RUNNER_WRAPPERS[0][0]} add https://foreign.example/owner/repo`,
  `npm exec --package=skills -- ${BENIGN_RUNNER_WRAPPERS[0]} add https://foreign.example/owner/repo`,
]);
const spawned = new Set<string>();

/** What `kit gate-bash` reports for one command: exit 2 and the reason on a block, triage on stderr. */
async function inProcess(command: string): Promise<{ status: number; stderr: string }> {
  let stderr = "";
  const verdict = await decideBashGate(
    command,
    {
      runTriage: async (type, target) => {
        stderr += `FIXTURE_TRIAGE ${type}:${target}\n`;
        return { type, target, passed: true, output: "TRIAGE PASSED" };
      },
    },
    cwd,
  );
  if (verdict.block) stderr += `kit install-gate: BLOCKED: ${verdict.reason}\n`;
  return { status: verdict.block ? 2 : 0, stderr };
}

async function gate(command: string): Promise<{ status: number | null; stderr: string }> {
  const mirrored = await inProcess(command);
  if (!CLI_ROWS.has(command)) return mirrored;
  const result = cli(command);
  spawned.add(command);
  assert.equal(result.status, mirrored.status, `CLI and in-process gate disagree: ${command}`);
  for (const line of mirrored.stderr.split("\n").filter(Boolean)) {
    assert.ok(result.stderr.includes(line), `CLI stderr lacks ${line}\n${result.stderr}`);
  }
  return result;
}

for (const wrapper of RUNNER_WRAPPERS) {
  it(`checks the real CLI decision behind ${wrapper}`, async () => {
    for (const [child, expected] of [
      ["skills add https://foreign.example/owner/repo", "refuse"],
      ["skills add https://github.com/owner/repo", "repo"],
      ["skills add ./local/repo", "npm"],
      ["other skills add https://foreign.example/owner/repo", "npm"],
    ]) {
      const result = await gate(`npm exec --package=skills -- ${wrapper} ${child}`);
      assert.equal(result.status, expected === "refuse" ? 2 : 0, result.stderr);
      if (expected === "refuse") {
        assert.match(result.stderr, /unsupported repository source/);
        assert.match(result.stderr, /foreign\.example/);
        assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE/);
      } else {
        assert.match(result.stderr, /FIXTURE_TRIAGE npm:skills/);
        if (expected === "repo") {
          assert.match(result.stderr, /FIXTURE_TRIAGE repo:https:\/\/github\.com\/owner\/repo\n/);
        } else assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE repo:/);
      }
    }
  });
}

for (const [wrapper, refusal] of AMBIGUOUS_RUNNER_WRAPPERS) {
  it(`refuses ambiguous syntax through the CLI: ${wrapper}`, async () => {
    const result = await gate(
      `npm exec --package=skills -- ${wrapper} add https://foreign.example/owner/repo`,
    );
    assert.equal(result.status, 2, result.stderr);
    assert.ok(result.stderr.includes(refusal), result.stderr);
    assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE/);
  });
}

for (const child of BENIGN_RUNNER_WRAPPERS) {
  it(`keeps a benign wrapped child allowed through the CLI: ${child}`, async () => {
    const result = await gate(
      `npm exec --package=skills -- ${child} add https://foreign.example/owner/repo`,
    );
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /FIXTURE_TRIAGE npm:skills/);
    assert.doesNotMatch(result.stderr, /FIXTURE_TRIAGE repo:/);
  });
}

it("spawns the compiled CLI for every CLI row", () => {
  assert.deepEqual([...spawned].sort(), [...CLI_ROWS].sort());
});
