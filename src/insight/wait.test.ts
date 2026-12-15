import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  computeWait,
  isToolResultOnly,
  isTypedPrompt,
  quantile,
  readWaitRows,
  sessionTimes,
  type WaitRow,
} from "./wait.js";
import { cmdInsight, formatDuration } from "../commands/insight.js";
import { captureFixture } from "./capture-coverage.test-support.js";

const at = (minute: number) => new Date(Date.UTC(2026, 11, 15, 9, minute)).toISOString();
const row = (
  type: string,
  minute: number,
  content = "x",
  sessionId = "s1",
  harness = "claude-code",
): WaitRow => ({
  sessionId,
  harness,
  type,
  content,
  timestamp: at(minute),
});

describe("kit insight wait — turns", () => {
  it("splits a session into agent time and time waiting on the person", () => {
    const rows = [
      row("user", 0, "fix the test"),
      row("assistant", 1),
      row("user", 2, "[Tool Result]"),
      row("assistant", 5),
      row("user", 25, "ship it"),
      row("assistant", 27),
      row("user", 30, "thanks"),
    ];
    const t = sessionTimes(rows);
    // Turn 1: 0 → 5 working, 5 → 25 waiting. Turn 2: 25 → 27 working, 27 → 30 waiting.
    assert.deepEqual(t.agent, [5 * 60_000, 2 * 60_000]);
    assert.deepEqual(t.wait, [20 * 60_000, 3 * 60_000]);
  });

  it("does not count a tool result as a prompt the person typed", () => {
    assert.equal(isToolResultOnly("[Tool Result]\n[Tool Result]"), true);
    assert.equal(isToolResultOnly("[Tool Result]\nand also this"), false);
    assert.equal(isTypedPrompt(row("user", 0, "[Tool Result]")), false);
    assert.equal(isTypedPrompt(row("user", 0, "  ")), false);
    assert.equal(isTypedPrompt(row("assistant", 0, "hello")), false);
    assert.equal(isTypedPrompt(row("user", 0, "hello")), true);
  });

  it("counts no turn when a prompt gets no answer, and skips rows without a usable time", () => {
    const rows = [
      row("user", 0, "first"),
      row("user", 3, "second"),
      { ...row("assistant", 4), timestamp: "not a time" },
      row("assistant", 6),
      row("user", 10, "third"),
    ];
    const t = sessionTimes(rows);
    assert.deepEqual(t.agent, [3 * 60_000]);
    assert.deepEqual(t.wait, [4 * 60_000]);
  });

  it("takes nearest-rank quantiles and none of an empty list", () => {
    assert.equal(quantile([], 0.5), null);
    assert.equal(quantile([1, 2, 3, 4], 0.5), 2);
    assert.equal(quantile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0.9), 9);
  });

  it("sums sessions overall and per harness", () => {
    const report = computeWait([
      row("user", 0, "a", "s1"),
      row("assistant", 2, "x", "s1"),
      row("user", 12, "b", "s1"),
      row("user", 0, "c", "s2", "codex"),
      row("assistant", 1, "x", "s2", "codex"),
      row("user", 4, "d", "s2", "codex"),
    ]);
    assert.equal(report.turns, 2);
    assert.equal(report.sessions, 2);
    assert.equal(report.agentMs, 3 * 60_000);
    assert.equal(report.waitMs, 13 * 60_000);
    assert.deepEqual(Object.keys(report.byHarness), ["claude-code", "codex"]);
    assert.equal(report.byHarness.codex?.waitMs, 3 * 60_000);
  });

  it("formats durations", () => {
    assert.equal(formatDuration(null), "-");
    assert.equal(formatDuration(45_000), "45s");
    assert.equal(formatDuration(12 * 60_000), "12m");
    assert.equal(formatDuration(185 * 60_000), "3h 05m");
  });
});

describe("kit insight wait — command", () => {
  for (const json of [false, true]) {
    it(`reads the memory store and leaves out subagent sessions (${json ? "json" : "text"})`, async (t) => {
      const { db } = await captureFixture(t);
      const add = (uuid: string, session: string, type: string, minute: number, content: string) =>
        db
          .prepare(
            "INSERT INTO messages (uuid, session_id, type, role, content, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
          )
          .run(uuid, session, type, type, content, at(minute));
      db.prepare("INSERT INTO sessions (session_id, harness) VALUES ('main', 'claude-code')").run();
      db.prepare(
        "INSERT INTO sessions (session_id, harness, is_agent_sidechain) VALUES ('sub', 'claude-code', 1)",
      ).run();
      add("m1", "main", "user", 0, "go");
      add("m2", "main", "assistant", 4, "done");
      add("m3", "main", "user", 10, "next");
      add("s1", "sub", "user", 0, "subagent task");
      add("s2", "sub", "assistant", 1, "ok");
      add("s3", "sub", "user", 50, "another task");
      assert.equal(readWaitRows(db).filter((r) => r.sessionId === "sub").length, 0);

      process.argv = ["node", "kit", "insight", "wait", ...(json ? ["--json"] : [])];
      const lines: string[] = [];
      t.mock.method(console, "log", (...values: unknown[]) => lines.push(values.join(" ")));
      assert.equal(await cmdInsight(), true);
      const output = lines.join("\n");
      if (json) {
        const report = JSON.parse(output);
        assert.equal(report.skipped, false);
        assert.equal(report.turns, 1);
        assert.equal(report.agentMs, 4 * 60_000);
        assert.equal(report.waitMs, 6 * 60_000);
      } else {
        assert.match(
          output,
          /1 turn\(s\) in 1 session\(s\) · agent 4m · waiting on you 6m \(60%\)/,
        );
      }
    });
  }

  it("says there is nothing to report on an empty store", async (t) => {
    await captureFixture(t);
    process.argv = ["node", "kit", "insight", "wait", "--json"];
    const lines: string[] = [];
    t.mock.method(console, "log", (...values: unknown[]) => lines.push(values.join(" ")));
    assert.equal(await cmdInsight(), true);
    const report = JSON.parse(lines.join("\n"));
    assert.equal(report.skipped, true);
    assert.equal(report.reason, "no indexed turns");
  });
});
