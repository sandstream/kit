/** Exact search (B350), recall receipts (B238) and the session-start account (B239). */
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { insertMessage, openMemoryDb, searchMessages, upsertSession } from "./db.js";
import { exactPattern, searchExact } from "./exact.js";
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

describe("exact search", () => {
  it("matches the marker as a whole word with its own punctuation", () => {
    const p = exactPattern("MARK-1");
    for (const text of ["MARK-1", "(MARK-1).", "x MARK-1, y", "a/MARK-1/b", "- MARK-1 -"])
      assert.ok(p.test(text), text);
    for (const text of [
      "MARK-10",
      "XMARK-1",
      "MARK-1-b",
      "a-MARK-1",
      "MARK 1",
      "mark-1",
      "MARK-1é",
    ])
      assert.ok(!p.test(text), text);
    assert.ok(exactPattern("a.*(b)").test("see a.*(b)c"), "no pattern characters, open end");
  });

  it("counts every match, past the limit and in quarantine, where the index finds more", () => {
    const db = store(["see MARK-1", "MARK-1 again", "MARK-10", "MARK 1", "MARK-1 bad"], [4]);
    const found = searchExact(db, "MARK-1", { limit: 1, projectPath: dir });
    assert.deepEqual(
      [found.total, found.quarantined, found.hits.map((h) => h.uuid)],
      [2, 1, ["m1"]],
    );
    const all = searchExact(db, "MARK-1", { limit: 9, includeQuarantined: true });
    assert.deepEqual([all.total, all.quarantined], [3, 0]);
    assert.equal(
      searchExact(db, "MARK-1", { limit: 9, projectPath: tmpdir() + "/other" }).total,
      0,
    );
    assert.ok(searchMessages(db, "MARK-1", { projectPath: dir }).length > 2);
    db.close();
  });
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
    writeReceipt("exact", [], { limit: 0, quarantined: 0 });
    assert.equal(readReceipts().length, 1);
    assert.ok(readFileSync(file(), "utf8").length < 1000);
    process.env.KIT_READ_ONLY = "1";
    writeReceipt("exact", [], { limit: 0, quarantined: 0 });
    assert.equal(readReceipts().length, 1);
  });
});

it("the session-start brief says how much it shows and leaves a receipt", () => {
  store(["one", "two", "three", "four"], [0]).close();
  const { context } = recoverSessionStart({ root: dir, limit: 2 });
  assert.match(context, /^Shown: 2 of 3 messages \(\d+ characters\)\.$/m);
  const [receipt] = readReceipts();
  assert.equal(receipt.surface, "session-start");
  assert.deepEqual(receipt.leftOut, { limit: 1, quarantined: 1 });
});
