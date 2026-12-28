import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openSqlite } from "../utils/sqlite.js";
import { openCodeImportAdapter } from "./opencode-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-opencode-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("opencode import adapter: reports missing when data dir does not exist", () => {
  withTempDir((dir) => {
    const res = openCodeImportAdapter.read({ sourceDir: join(dir, "nope") });
    assert.equal(res.status, "missing");
  });
});

it("opencode import adapter: reports ok with zero sessions when data dir is empty", () => {
  withTempDir((dir) => {
    const res = openCodeImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("opencode import adapter: reads opencode.db SQLite format idempotently", () => {
  withTempDir((dir) => {
    const db = openSqlite(join(dir, "opencode.db"));
    db.exec(`
      CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT);
      CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
      CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT);
    `);
    db.prepare("INSERT INTO session (id, directory) VALUES (?, ?)").run("s1", "/repo/app");
    db.prepare("INSERT INTO message (id, session_id, time_created, data) VALUES (?, ?, ?, ?)").run(
      "m1",
      "s1",
      1766836800000,
      JSON.stringify({ role: "user" }),
    );
    db.prepare("INSERT INTO part (id, message_id, session_id, data) VALUES (?, ?, ?, ?)").run(
      "p1",
      "m1",
      "s1",
      JSON.stringify({ type: "text", text: "Check build" }),
    );
    db.close();

    const first = openCodeImportAdapter.read({ sourceDir: dir });
    const second = openCodeImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    assert.equal(first.sessions[0]?.project, "/repo/app");
    assert.equal(first.sessions[0]?.messages[0]?.content, "Check build");
  });
});

it("opencode import adapter: reads legacy storage/ JSON tree", () => {
  withTempDir((dir) => {
    const sessDir = join(dir, "storage", "session", "proj");
    const msgDir = join(dir, "storage", "message", "s2");
    const partDir = join(dir, "storage", "part", "m2");
    mkdirSync(sessDir, { recursive: true });
    mkdirSync(msgDir, { recursive: true });
    mkdirSync(partDir, { recursive: true });
    writeFileSync(join(sessDir, "s2.json"), JSON.stringify({ id: "s2", directory: "/repo/old" }));
    writeFileSync(
      join(msgDir, "m2.json"),
      JSON.stringify({ id: "m2", sessionID: "s2", role: "assistant" }),
    );
    writeFileSync(
      join(partDir, "p2.json"),
      JSON.stringify({ type: "text", messageID: "m2", text: "Legacy reply" }),
    );

    const res = openCodeImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status !== "ok") return;
    assert.equal(res.sessions.length, 1);
    assert.equal(res.sessions[0]?.messages[0]?.role, "assistant");
    assert.equal(res.sessions[0]?.messages[0]?.content, "Legacy reply");
  });
});
