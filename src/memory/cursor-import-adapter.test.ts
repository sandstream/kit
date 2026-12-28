import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openSqlite } from "../utils/sqlite.js";
import { cursorImportAdapter } from "./cursor-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-cursor-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function createCursorDb(dbPath: string, rows: [string, string][]): void {
  const db = openSqlite(dbPath);
  db.exec("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)");
  const stmt = db.prepare("INSERT INTO cursorDiskKV (key, value) VALUES (?, ?)");
  for (const [k, v] of rows) stmt.run(k, v);
  db.close();
}

it("cursor import adapter: reports missing when state.vscdb does not exist", () => {
  withTempDir((dir) => {
    const res = cursorImportAdapter.read({ sourceDir: join(dir, "state.vscdb") });
    assert.equal(res.status, "missing");
  });
});

it("cursor import adapter: reports ok with zero sessions when table is empty", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "state.vscdb");
    createCursorDb(dbPath, []);
    const res = cursorImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
      assert.equal(res.corruptLines, 0);
    }
  });
});

it("cursor import adapter: reports corrupt when only malformed bubble JSON exists", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "state.vscdb");
    createCursorDb(dbPath, [["bubbleId:c1:b1", "{bad-json"]]);
    const res = cursorImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("cursor import adapter: reads user and assistant bubbles idempotently", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "state.vscdb");
    createCursorDb(dbPath, [
      ["bubbleId:c1:b1", JSON.stringify({ type: 1, text: "Run lint" })],
      ["bubbleId:c1:b2", JSON.stringify({ type: 2, text: "Lint passed." })],
      ["composerData:c1", JSON.stringify({ ignored: true })],
    ]);
    const first = cursorImportAdapter.read({ sourceDir: dbPath });
    const second = cursorImportAdapter.read({ sourceDir: dbPath });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.toolCaptureSupported, false);
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.sessionId, "cursor:c1");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.role, "user");
    assert.equal(batch.messages[0]?.content, "Run lint");
    assert.equal(batch.messages[1]?.role, "assistant");
    assert.equal(batch.messages[1]?.content, "Lint passed.");
  });
});
