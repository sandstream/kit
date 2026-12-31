/** Recall receipts (B238) and the session-start account (B239). */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { insertMessage, openMemoryDb, searchMessages, upsertSession } from "./db.js";
import { recoverSessionStart } from "./hook.js";
import { readReceipts, recordSearch, writeReceipt } from "./recall-receipts.js";

const KEYS = [
  "KIT_MEMORY_DIR",
  "KIT_MEMORY_DB",
  "CLAUDE_CODE_SESSION_ID",
  "KIT_READ_ONLY",
] as const;
let dir: string;
let saved: (string | undefined)[];
const file = () => join(dir, "recall-receipts.jsonl");

/** One stored message per text, `m0`, `m1`, …; `hidden` ones are quarantined. */
function store(texts: string[], hidden: number[] = []) {
  const db = openMemoryDb();
  upsertSession(db, { sessionId: "s", harness: "claude-code" });
  texts.forEach((content, i) => {
    const timestamp = `2026-12-01T00:00:${String(i).padStart(2, "0")}Z`;
    const about = { sessionId: "s", role: "user", type: "user", cwd: dir, timestamp };
    insertMessage(db, { uuid: `m${i}`, content, ...about });
  });
  for (const i of hidden)
    db.prepare("UPDATE messages SET quarantined = 1 WHERE uuid = ?").run(`m${i}`);
  return db;
}

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-receipts-")));
  saved = KEYS.map((k) => process.env[k]);
  for (const k of KEYS) delete process.env[k];
  process.env.KIT_MEMORY_DIR = dir;
  process.env.CLAUDE_CODE_SESSION_ID = "session-a";
});

afterEach(() => {
  KEYS.forEach((k, i) => {
    if (saved[i] === undefined) delete process.env[k];
    else process.env[k] = saved[i];
  });
  rmTemp(dir);
});

describe("recall receipts", () => {
  it("record who saw which message and what was left out, never the text", () => {
    const db = store(["alpha one", "alpha two", "alpha three", "alpha four"], [3]);
    const opts = { projectPath: dir };
    recordSearch(db, "search", "alpha", searchMessages(db, "alpha", { ...opts, limit: 1 }), opts);
    db.close();
    const [receipt] = readReceipts();
    assert.equal(receipt.session, "session-a");
    assert.deepEqual(receipt.leftOut, { limit: 2, quarantined: 1 });
    assert.equal(receipt.shown.length, 1);
    assert.doesNotMatch(readFileSync(file(), "utf8"), /alpha/);
    assert.equal(readReceipts(receipt.shown[0].uuid ?? "").length, 1);
    assert.equal(readReceipts("m3").length, 0, "a quarantined message reached no session");
  });

  it("skip a broken line, keep one older file, and write none in read-only mode", () => {
    writeFileSync(file(), `{"cut\n${"x".repeat(1_000_001)}\n`);
    for (const _ of [1, 2]) writeReceipt("exact", [], { limit: 0, quarantined: 0 });
    assert.equal(readReceipts().length, 2, "one in the older file, one in the new");
    assert.ok(readFileSync(file(), "utf8").length < 1000);
    process.env.KIT_READ_ONLY = "1";
    writeReceipt("exact", [], { limit: 0, quarantined: 0 });
    assert.equal(readReceipts().length, 2);
  });
});

it("the session-start brief says how much it shows and leaves a receipt", () => {
  store(["one", "two", "three", "four"], [0]).close();
  const { context } = recoverSessionStart({ root: dir, limit: 2, session: "from-hook" });
  assert.match(context, /^Shown: 2 of 3 messages \(\d+ characters\)\.$/m);
  const [receipt] = readReceipts();
  assert.deepEqual([receipt.surface, receipt.session], ["session-start", "from-hook"]);
  assert.deepEqual(receipt.leftOut, { limit: 1, quarantined: 1 });
});

describe("session start and tool-call markers", () => {
  it("fills the brief with what was said, not with rows that only mark a tool call", () => {
    const said = ["the parser drops empty lines", "[Tool: Bash] fails here, why?"];
    const mixed = "I will run the tests\n[Tool: Bash]";
    const markers = ["[Tool: Bash]", "[Tool Result]", "[Tool: Read]\n[Tool: mcp__x__y]"];
    store([...said, mixed, ...markers, ...markers, ...markers]).close();
    const { context } = recoverSessionStart({ root: dir });
    for (const text of [...said, "I will run the tests"]) assert.ok(context.includes(text), text);
    assert.ok(!context.includes("[Tool Result]"), context);
    assert.match(context, /Shown: 3 of 3 messages/);
  });
});
