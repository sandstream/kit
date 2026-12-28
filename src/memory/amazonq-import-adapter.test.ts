import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openSqlite } from "../utils/sqlite.js";
import { amazonQImportAdapter } from "./amazonq-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-amazonq-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function createQDb(dbPath: string, rows: [string, string][]): void {
  const db = openSqlite(dbPath);
  db.exec("CREATE TABLE conversations (key TEXT PRIMARY KEY, value TEXT)");
  const stmt = db.prepare("INSERT INTO conversations (key, value) VALUES (?, ?)");
  for (const [k, v] of rows) stmt.run(k, v);
  db.close();
}

it("amazonq import adapter: reports missing when db does not exist", () => {
  withTempDir((dir) => {
    const res = amazonQImportAdapter.read({ sourceDir: join(dir, "data.sqlite3") });
    assert.equal(res.status, "missing");
  });
});

it("amazonq import adapter: reports ok when conversations table is empty", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createQDb(dbPath, []);
    const res = amazonQImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("amazonq import adapter: reports corrupt when only malformed json exists", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createQDb(dbPath, [["/repo/bad", "{broken"]]);
    const res = amazonQImportAdapter.read({ sourceDir: dbPath });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("amazonq import adapter: parses Prompt and Response turns idempotently", () => {
  withTempDir((dir) => {
    const dbPath = join(dir, "data.sqlite3");
    createQDb(dbPath, [
      [
        "/repo/app",
        JSON.stringify({
          history: [
            {
              user: { content: { Prompt: { prompt: "Explain IAM roles" } } },
              assistant: { Response: { content: "IAM roles grant temporary credentials." } },
            },
          ],
        }),
      ],
    ]);

    const first = amazonQImportAdapter.read({ sourceDir: dbPath });
    const second = amazonQImportAdapter.read({ sourceDir: dbPath });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.project, "/repo/app");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.role, "user");
    assert.equal(batch.messages[0]?.content, "Explain IAM roles");
    assert.equal(batch.messages[1]?.role, "assistant");
    assert.equal(batch.messages[1]?.content, "IAM roles grant temporary credentials.");
  });
});
