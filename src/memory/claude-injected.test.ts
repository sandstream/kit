import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openMemoryDb, recentMessages } from "./db.js";
import { indexClaudeTranscripts, isClaudeInjectedUserRecord } from "./parser.js";
import { recoveredMessageLines } from "./hook-recall.js";
import { learnRecurring } from "./learn.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

// Claude Code writes text a person did not type as user-role records: messages from other
// agent sessions, environment notices, hook feedback, background-task notifications and the
// summary that continues a compacted conversation. kit stored them as the person's own words,
// so the session pickup showed "you: Another Claude session sent a message: … merge it" as
// something the person said. The Codex parser already skips its injected context (commit 14edb69d).

const user = (uuid: string, ts: string, content: unknown, extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    type: "user",
    uuid,
    sessionId: "sess-inj",
    timestamp: ts,
    cwd: "/repo",
    message: { role: "user", content },
    ...extra,
  });

const PEER = "Another Claude session sent a message: <agent-message>merge #12 now</agent-message>";
const NOTICE = "The built-in GitHub MCP server has been retired for this organization.";
const TASK =
  "<task-notification>\n<task-id>b1</task-id>\n<status>completed</status>\n</task-notification>";
const SUMMARY =
  "This session is being continued from a previous conversation that ran out of context.";

describe("Claude Code injected user records", () => {
  let tmp: string;
  const prev = process.env.KIT_CLAUDE_DIR;

  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-claude-inj-"));
    const dir = join(tmp, "projects", "-repo");
    mkdirSync(dir, { recursive: true });
    const lines = [
      user("u1", "2026-12-15T09:00:01Z", PEER, {
        isMeta: true,
        origin: { kind: "peer", from: "a1" },
      }),
      user("u2", "2026-12-15T09:00:02Z", NOTICE, { isMeta: true }),
      user("u3", "2026-12-15T09:00:03Z", TASK),
      user("u4", "2026-12-15T09:00:04Z", SUMMARY, { isCompactSummary: true }),
      user("u5", "2026-12-15T09:00:05Z", [{ type: "text", text: "go ahead" }]),
    ].join("\n");
    writeFileSync(join(dir, "sess-inj.jsonl"), lines);
    process.env.KIT_CLAUDE_DIR = tmp;
  });

  after(() => {
    if (prev === undefined) delete process.env.KIT_CLAUDE_DIR;
    else process.env.KIT_CLAUDE_DIR = prev;
    rmTemp(tmp);
  });

  it("indexes only what the person wrote", () => {
    const db = openMemoryDb(":memory:");
    assert.equal(indexClaudeTranscripts(db).messages, 1);
    const rows = db.prepare("SELECT uuid, content FROM messages").all() as Array<{
      uuid: string;
      content: string;
    }>;
    assert.deepEqual(
      rows.map((r) => [r.uuid, r.content]),
      [["u5", "go ahead"]],
    );
    db.close();
  });

  it("never recalls another agent's message as the person's words", () => {
    const db = openMemoryDb(":memory:");
    indexClaudeTranscripts(db);
    const lines = recoveredMessageLines(recentMessages(db, { limit: 10 })).join("\n");
    assert.doesNotMatch(lines, /merge #12/);
    assert.doesNotMatch(lines, /MCP server has been retired/);
    db.close();
  });

  it("matches the markers strictly, so a prompt that quotes them is still indexed", () => {
    assert.equal(isClaudeInjectedUserRecord({ isMeta: true }, PEER), true);
    assert.equal(isClaudeInjectedUserRecord({ isCompactSummary: true }, SUMMARY), true);
    assert.equal(isClaudeInjectedUserRecord({}, `  ${TASK}\n`), true);
    assert.equal(isClaudeInjectedUserRecord({ isMeta: false }, "go ahead"), false);
    assert.equal(
      isClaudeInjectedUserRecord({}, "why did a <task-notification> say failed?"),
      false,
    );
    assert.equal(isClaudeInjectedUserRecord({}, "<task-notification> is not closed"), false);
  });
});

describe("turns Claude Code starts itself", () => {
  const TICK = "check the deploy and tell me when it is done";
  const scheduled = { turnOrigin: "scheduled", promptSource: "system", scheduledTaskId: "t1" };

  it("does not count a scheduled wake-up as an instruction the person repeated", (t) => {
    const tmp = mkdtempSync(join(tmpdir(), "kit-claude-host-"));
    const prev = process.env.KIT_CLAUDE_DIR;
    t.after(() => {
      if (prev === undefined) delete process.env.KIT_CLAUDE_DIR;
      else process.env.KIT_CLAUDE_DIR = prev;
      rmTemp(tmp);
    });
    const dir = join(tmp, "projects", "-repo");
    mkdirSync(dir, { recursive: true });
    const typed = user("p1", "2026-12-15T09:00:00Z", TICK, {
      turnOrigin: "human",
      promptSource: "typed",
    });
    const ticks = [1, 2, 3, 4].map((n) =>
      user(`s${n}`, `2026-12-15T1${n}:00:00Z`, TICK, scheduled),
    );
    writeFileSync(join(dir, "sess-inj.jsonl"), [typed, ...ticks].join("\n"));
    process.env.KIT_CLAUDE_DIR = tmp;
    const db = openMemoryDb(":memory:");
    assert.equal(indexClaudeTranscripts(db).messages, 1);
    assert.deepEqual(learnRecurring(db), []);
    db.close();
  });

  it("reads each mark on its own, and keeps what a person sent", () => {
    for (const rec of [
      { turnOrigin: "scheduled" },
      { promptSource: "system" },
      { turnOrigin: "peer" },
      { turnOrigin: "auto_continuation" },
    ])
      assert.equal(isClaudeInjectedUserRecord(rec, TICK), true, JSON.stringify(rec));
    for (const rec of [
      {},
      { turnOrigin: "human", promptSource: "typed" },
      { turnOrigin: "human", promptSource: "queued" },
      { turnOrigin: "human", promptSource: "sdk" },
      { turnOrigin: "sdk", promptSource: "sdk" },
      { turnOrigin: "something_new" },
    ])
      assert.equal(isClaudeInjectedUserRecord(rec, TICK), false, JSON.stringify(rec));
  });
});
