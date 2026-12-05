/**
 * The pre-handler steps both entries share (cli.ts and the slim gate entry): which verbs are
 * gates, and that a refusal before the handler blocks a gate (exit 2) and fails other verbs with 1.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyReadOnlyAndPolicy, GATE_VERBS, usageRefused } from "./cli-policy.js";
import { COMMAND_AUDIENCE } from "./cli.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** Run `fn` with stderr muted and process.exitCode restored; returns the exit code it set. */
async function exitCodeOf(fn: () => unknown): Promise<number | string | null | undefined> {
  const write = process.stderr.write.bind(process.stderr);
  const before = process.exitCode;
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    await fn();
    return process.exitCode;
  } finally {
    process.stderr.write = write;
    process.exitCode = before;
  }
}

describe("GATE_VERBS", () => {
  it("is every gate-* harness verb in the CLI registry", () => {
    const gates = Object.entries(COMMAND_AUDIENCE)
      .filter(([verb, audience]) => verb.startsWith("gate-") && audience === "harness")
      .map(([verb]) => verb)
      .sort();
    assert.deepEqual([...GATE_VERBS].sort(), gates);
  });
});

describe("refusals before the handler", () => {
  it("an undeclared flag blocks a gate with 2, another verb with 1", async () => {
    const argv = process.argv;
    try {
      process.argv = [argv[0], argv[1], "gate-env", "--bogus"];
      assert.equal(
        await exitCodeOf(() => usageRefused(["gate-env", "--bogus"], [], "gate-env", true)),
        2,
      );
      process.argv = [argv[0], argv[1], "status", "--bogus"];
      assert.equal(
        await exitCodeOf(() => usageRefused(["status", "--bogus"], [], "status", true)),
        1,
      );
    } finally {
      process.argv = argv;
    }
  });

  it("an unreadable .kit.toml blocks a gate; no .kit.toml lets it run", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-cli-policy-"));
    const cwd = process.cwd();
    t.after(() => {
      process.chdir(cwd);
      rmTemp(dir);
    });
    process.chdir(dir);
    let ran: boolean | undefined;
    assert.equal(
      await exitCodeOf(async () => (ran = await applyReadOnlyAndPolicy(["gate-fs"], "gate-fs"))),
      undefined,
    );
    assert.equal(ran, true);
    writeFileSync(join(dir, ".kit.toml"), "[[[");
    assert.equal(
      await exitCodeOf(async () => (ran = await applyReadOnlyAndPolicy(["gate-fs"], "gate-fs"))),
      2,
    );
    assert.equal(ran, false);
  });
});
