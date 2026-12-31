import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openSqlite } from "../utils/sqlite.js";
import { kiroImportAdapter } from "./kiro-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-kiro-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function createKiroDb(dbPath: string, table: string, rows: [string, string][]): void {
  const db = openSqlite(dbPath);
  db.exec(`CREATE TABLE ${table} (key TEXT PRIMARY KEY, value TEXT)`);
  const stmt = db.prepare(`INSERT INTO ${table} (key, value) VALUES (?, ?)`);
  for (const [k, v] of rows) stmt.run(k, v);
  db.close();
}

it("kiro import adapter: reports missing when db does not exist", () => {
  withTempDir((dir) => {
    const res = kiroImportAdapter.read({ sourceDir: join(dir, "data.sqlite3") });
    assert.equal(res.status, "missing");
  });
});

it("kiro import adapter: reports ok when conversations table is empty", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createKiroDb(dbPath, "conversations", []);
    const res = kiroImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("kiro import adapter: reports corrupt when only malformed json exists", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createKiroDb(dbPath, "conversations", [["/repo/bad", "{broken"]]);
    const res = kiroImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("kiro import adapter: reads conversations_v2 idempotently", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createKiroDb(dbPath, "conversations_v2", [
      [
        "/repo/kiro-app",
        JSON.stringify({
          history: [
            {
              user: { prompt: "Summarize changes" },
              assistant: { content: "All tests pass." },
            },
          ],
        }),
      ],
    ]);

    const first = kiroImportAdapter.read({ sourceDir: dbPath });
    const second = kiroImportAdapter.read({ sourceDir: dbPath });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.project, "/repo/kiro-app");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.content, "Summarize changes");
    assert.equal(batch.messages[1]?.content, "All tests pass.");
  });
});

it("kiro import adapter: reads the newer table when the old one was left behind", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    const said = (text: string) => JSON.stringify({ history: [{ user: text }] });
    createKiroDb(dbPath, "conversations", [["/repo", said("old")]]);
    createKiroDb(dbPath, "conversations_v2", [["/repo", said("new")]]);
    const res = kiroImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "ok");
    if (res.status === "ok") assert.equal(res.sessions[0]?.messages[0]?.content, "new");
  });
});
