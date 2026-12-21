import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { COMMANDS } from "./cli.js";
import { WRITE_SURFACE, matchWriteSurface } from "./read-only-surface.js";
import {
  MUTATING_COMMANDS,
  PURE_READ_COMMANDS,
  READ_INVOCATIONS,
  SHARD_COUNT,
  commandShard,
  makeMatrixProject,
  runRefusalCase,
} from "./read-only-surface-matrix.test-support.js";

describe("read-only classifier matrix", () => {
  it("classifies every mutating CLI form", () => {
    const actual = MUTATING_COMMANDS.map(({ label, args }) => ({
      label,
      operation: matchWriteSurface(["node", "kit", ...args])?.operation ?? null,
    }));
    const expected = MUTATING_COMMANDS.map(({ label, operation }) => ({ label, operation }));

    assert.deepEqual(actual, expected);
  });

  it("preserves every reviewed read form", () => {
    for (const command of PURE_READ_COMMANDS) {
      assert.equal(matchWriteSurface(["node", "kit", command]), null, command);
    }
    for (const args of READ_INVOCATIONS) {
      assert.equal(matchWriteSurface(["node", "kit", ...args]), null, args.join(" "));
    }
  });

  it("accounts for every registered top-level command", () => {
    const mutationCapable = new Set(MUTATING_COMMANDS.map(({ args }) => args[0]));
    const overlap = PURE_READ_COMMANDS.filter((command) => mutationCapable.has(command));
    assert.deepEqual(overlap, [], "commands classified as both read and mutation-capable");

    const reviewed = new Set([...PURE_READ_COMMANDS, ...mutationCapable]);
    assert.deepEqual([...reviewed].sort(), Object.keys(COMMANDS).sort());
  });

  it("assigns every mutation to exactly one dispatch shard", () => {
    const assigned = Array.from({ length: SHARD_COUNT }, (_, index) => commandShard(index)).flat();
    assert.equal(assigned.length, MUTATING_COMMANDS.length);
    assert.deepEqual(new Set(assigned), new Set(MUTATING_COMMANDS));
  });

  it("has a test file for each dispatch shard", () => {
    const extension = import.meta.url.endsWith(".ts") ? "ts" : "js";
    for (let index = 1; index <= SHARD_COUNT; index++) {
      const name = `read-only-surface-matrix-${String(index).padStart(2, "0")}.test.${extension}`;
      assert.equal(existsSync(new URL(name, import.meta.url)), true, name);
    }
  });

  it("keeps write-surface operation names unambiguous", () => {
    const operations = WRITE_SURFACE.map(({ operation }) => operation);
    assert.equal(new Set(operations).size, operations.length);
  });
});

describe("read-only dispatch evidence", () => {
  // Windows shard 7/8 once lost the first refusal record of shard 4 and showed nothing else: the
  // child said "[kit] audit-log append failed: <cause>" on stderr and the matrix threw it away.
  it("names the command and shows its stderr when its refusal record is missing", () => {
    const dir = makeMatrixProject();
    const home = mkdtempSync(join(tmpdir(), "kit-ro-matrix-home-"));
    try {
      // A directory where the log should be makes the append fail the same way on every OS.
      mkdirSync(join(dir, ".kit-audit.jsonl"));
      const agentConfig = MUTATING_COMMANDS.find(({ label }) => label === "agent-config");
      assert.ok(agentConfig);
      const failure = runRefusalCase(dir, home, agentConfig, "env");
      assert.ok(failure, "a missing refusal record must be reported");
      assert.match(failure, /^agent-config: /);
      assert.match(failure, /no read-only-mode-refusal record for "agent-config"/);
      assert.match(failure, /\[kit\] audit-log append failed: /);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });

  it("reports nothing for a refusal that was recorded", () => {
    const dir = makeMatrixProject();
    const home = mkdtempSync(join(tmpdir(), "kit-ro-matrix-home-"));
    try {
      const agentConfig = MUTATING_COMMANDS.find(({ label }) => label === "agent-config");
      assert.ok(agentConfig);
      assert.equal(runRefusalCase(dir, home, agentConfig, "env"), null);
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    }
  });
});
