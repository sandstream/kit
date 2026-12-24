/** `kit memory search --exact` (B350): the text as written, whole words, every match counted. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { insertMessage, openMemoryDb, searchMessages, upsertSession } from "./db.js";
import { exactPattern, searchExact } from "./exact.js";

const PROJECT = "/work/project";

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
    const db = openMemoryDb(":memory:");
    upsertSession(db, { sessionId: "s", harness: "claude-code" });
    ["see MARK-1", "MARK-1 again", "MARK-10", "MARK 1", "MARK-1 bad"].forEach((content, i) => {
      const about = { sessionId: "s", role: "user", type: "user", cwd: PROJECT };
      insertMessage(db, { uuid: `m${i}`, content, timestamp: `2026-12-01T00:00:0${i}Z`, ...about });
    });
    db.exec("UPDATE messages SET quarantined = 1 WHERE uuid = 'm4'");
    const found = searchExact(db, "MARK-1", { limit: 1, projectPath: PROJECT });
    assert.deepEqual(
      [found.total, found.quarantined, found.hits.map((h) => h.uuid)],
      [2, 1, ["m1"]],
    );
    const all = searchExact(db, "MARK-1", { limit: 9, includeQuarantined: true });
    assert.deepEqual([all.total, all.quarantined], [3, 0]);
    assert.equal(searchExact(db, "MARK-1", { limit: 9, projectPath: "/other" }).total, 0);
    assert.ok(searchMessages(db, "MARK-1", { projectPath: PROJECT }).length > 2);
    db.close();
  });
});
