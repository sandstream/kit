import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { insertMessage, openMemoryDb, searchMessages, upsertSession } from "./db.js";
import { isNotWritableError, openMemoryDbForRead } from "./db-read.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

// A sandboxed agent (Claude Code, T3 Code, Codex) can read ~/.kit but not write it.
// `kit memory search` used to open the store read-write and fail with
// "unable to open database file", although the hook tells the agent to run it every prompt.

function seedStore(dir: string): string {
  const path = join(dir, "memory.db");
  const db = openMemoryDb(path);
  upsertSession(db, { sessionId: "s1", harness: "claude-code", project: "/repo" });
  insertMessage(db, {
    uuid: "u1",
    sessionId: "s1",
    type: "user",
    role: "user",
    content: "decision about october pricing",
  });
  db.close(); // the last close checkpoints and removes the -wal and -shm sidecars
  return path;
}

const posixNonRoot = process.platform !== "win32" && process.getuid?.() !== 0;

describe("openMemoryDbForRead", () => {
  it("opens read-write when the store is writable", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-mem-read-"));
    try {
      const { db, writable } = openMemoryDbForRead(seedStore(dir));
      assert.equal(writable, true);
      assert.equal(searchMessages(db, "october").length, 1);
      db.close();
    } finally {
      rmTemp(dir);
    }
  });

  it(
    "reads an existing store when its directory cannot be written",
    {
      skip: posixNonRoot
        ? false
        : "needs POSIX directory modes; root and Windows ignore chmod 0o500",
    },
    () => {
      const dir = mkdtempSync(join(tmpdir(), "kit-mem-read-"));
      const path = seedStore(dir);
      chmodSync(path, 0o400);
      chmodSync(dir, 0o500);
      try {
        assert.throws(() => openMemoryDb(path), isNotWritableError);
        const { db, writable } = openMemoryDbForRead(path);
        assert.equal(writable, false);
        const hits = searchMessages(db, "october");
        assert.equal(hits.length, 1);
        assert.equal(hits[0]?.uuid, "u1");
        db.close();
      } finally {
        chmodSync(dir, 0o700);
        chmodSync(path, 0o600);
        rmTemp(dir);
      }
    },
  );

  it("does not hide a broken store behind the read-only fallback", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-mem-read-"));
    const path = join(dir, "memory.db");
    writeFileSync(path, "this is not a sqlite database, it is long enough to have a header");
    try {
      assert.throws(
        () => openMemoryDbForRead(path),
        (err) => !isNotWritableError(err),
      );
    } finally {
      rmTemp(dir);
    }
  });
});

describe("isNotWritableError", () => {
  it("accepts filesystem and SQLite write refusals", () => {
    assert.equal(isNotWritableError({ code: "EACCES" }), true);
    assert.equal(isNotWritableError({ code: "EPERM" }), true);
    assert.equal(isNotWritableError({ code: "EROFS" }), true);
    assert.equal(isNotWritableError({ errcode: 14 }), true); // SQLITE_CANTOPEN
    assert.equal(isNotWritableError({ errcode: 8 }), true); // SQLITE_READONLY
    assert.equal(isNotWritableError({ errcode: 8 | (1 << 8) }), true); // extended READONLY code
  });

  it("rejects other failures", () => {
    assert.equal(isNotWritableError({ errcode: 26 }), false); // SQLITE_NOTADB
    assert.equal(isNotWritableError({ code: "ENOENT" }), false);
    assert.equal(isNotWritableError(new Error("boom")), false);
    assert.equal(isNotWritableError(undefined), false);
  });
});
