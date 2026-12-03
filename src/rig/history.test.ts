import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { RunOutcome } from "./adjudicate.js";
import { describeOutcome, historyLines, outcomeChanges } from "./history.js";
import type { ResultRecord, RigResult } from "./store.js";

const ID = "e".repeat(64);

function outcome(run: string, caught: string[], failed?: string): RunOutcome {
  return {
    config: "A",
    run,
    target: "t1",
    targetKind: "defect",
    caught,
    missed: caught.length ? [] : ["d1"],
    duplicates: 0,
    falsePositives: 0,
    unmatched: 0,
    ...(failed === undefined ? {} : { failed }),
  };
}

function record(file: string, at: string, outcomes: RunOutcome[], signed = false): ResultRecord {
  const result: RigResult = {
    inputId: ID,
    adjudicatedAt: at,
    outcomes,
    unknownTargets: [],
    stats: [],
    warnings: [],
    receipt: { inputId: ID, findings: [], summary: {}, signature: signed ? "c2ln" : null },
  };
  return { file, result };
}

describe("outcomeChanges", () => {
  it("names a run-target whose outcome a later adjudication changed, with both times", () => {
    const records = [
      record("1.json", "2026-12-01T00:00:00.000Z", [outcome("r1", ["d1"]), outcome("r2", [])]),
      record("2.json", "2026-12-02T00:00:00.000Z", [outcome("r1", []), outcome("r2", [])]),
    ];
    const changes = outcomeChanges(records);
    assert.equal(changes.length, 1);
    assert.deepEqual(
      [changes[0].run, changes[0].from, changes[0].to],
      ["r1", "2026-12-01T00:00:00.000Z", "2026-12-02T00:00:00.000Z"],
    );
    assert.match(changes[0].before, /caught \[d1\]/);
    assert.match(changes[0].after, /missed \[d1\]/);
  });

  it("reports a run that disappeared, ignores a new run and skips unreadable records", () => {
    const records = [
      record("1.json", "2026-12-01T00:00:00.000Z", [outcome("r1", ["d1"])]),
      { file: "torn.json", result: null },
      record("3.json", "2026-12-03T00:00:00.000Z", [outcome("r2", ["d1"])]),
    ];
    const changes = outcomeChanges(records);
    assert.deepEqual(
      changes.map((c) => [c.run, c.after]),
      [["r1", "absent"]],
    );
  });

  it("describes a failed run with its reason", () => {
    assert.match(describeOutcome(outcome("r1", [], "timeout")), /failed \(timeout\)/);
  });
});

describe("historyLines", () => {
  it("lists every kept adjudication and each change", () => {
    const records = [
      record("1.json", "2026-12-01T00:00:00.000Z", [outcome("r1", ["d1"])], true),
      { file: "torn.json", result: null },
      record("2.json", "2026-12-02T00:00:00.000Z", [outcome("r1", [])]),
    ];
    const text = historyLines(records, outcomeChanges(records)).join("\n");
    assert.match(text, /Adjudications \(3 kept, oldest first\):/);
    assert.match(text, /1\.json {2}signed/);
    assert.match(text, /torn\.json {2}unreadable/);
    assert.match(text, /changed: config A run r1 target t1/);
  });

  it("says when nothing changed, and when no history was kept", () => {
    const same = [
      record("1.json", "2026-12-01T00:00:00.000Z", [outcome("r1", ["d1"])]),
      record("2.json", "2026-12-02T00:00:00.000Z", [outcome("r1", ["d1"])]),
    ];
    assert.match(historyLines(same, []).join("\n"), /no outcome changed/);
    assert.match(historyLines([], []).join("\n"), /none kept/);
  });
});
