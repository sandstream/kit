import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { insertMessage, openMemoryDb, upsertSession } from "./db.js";
import { openMemoryModule, type MemoryModuleOpenResult } from "./module.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-memory-module-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertReady(
  res: MemoryModuleOpenResult,
): asserts res is Extract<MemoryModuleOpenResult, { state: "ready" }> {
  assert.equal(res.state, "ready", `expected ready, got ${res.state}`);
}

describe("memory internal module interface (phase 2a)", () => {
  it("distinguishes missing from unreadable stores", () => {
    withTempDir((dir) => {
      const missingPath = join(dir, "missing.db");
      const missing = openMemoryModule({ path: missingPath });
      assert.equal(missing.state, "missing");
      assert.equal(missing.path, missingPath);

      const corruptPath = join(dir, "corrupt.db");
      writeFileSync(corruptPath, "not a sqlite database");
      const unreadable = openMemoryModule({ path: corruptPath });
      assert.equal(unreadable.state, "unreadable");
      assert.equal(unreadable.path, corruptPath);
      if (unreadable.state === "unreadable") {
        assert.ok(unreadable.reason.length > 0);
      }

      const unreadableRo = openMemoryModule({ path: corruptPath, readOnly: true });
      assert.equal(unreadableRo.state, "unreadable");
    });
  });

  it("supports search, stats and tombstone forget without exposing raw db writes", () => {
    withTempDir((dir) => {
      const dbPath = join(dir, "memory.db");
      const seed = openMemoryDb(dbPath);
      upsertSession(seed, { sessionId: "sess-1", harness: "claude-code", project: dir });
      insertMessage(seed, {
        uuid: "msg-1",
        sessionId: "sess-1",
        type: "user",
        role: "user",
        content: "unique sentinel phrase zebra-quartz",
        timestamp: "2026-12-27T10:00:00Z",
      });
      seed.close();

      const res = openMemoryModule({ path: dbPath });
      assertReady(res);
      try {
        assert.equal(res.writable, true);
        assert.equal("db" in res.store, false);
        assert.equal(res.store.stats().messages, 1);

        const hits = res.store.search("zebra-quartz");
        assert.equal(hits.length, 1);
        assert.equal(hits[0]?.uuid, "msg-1");

        const proof = res.store.forget("msg-1", "module contract test");
        assert.equal(proof.found, true);
        assert.equal(proof.ok, true);
        assert.equal(proof.tombstoned, true);
        assert.equal(res.store.tombstoneCount(), 1);
        assert.equal(res.store.search("zebra-quartz").length, 0);

        // Tombstone blocks re-import of the forgotten message uuid.
        const reopen = openMemoryDb(dbPath);
        const reinserted = insertMessage(reopen, {
          uuid: "msg-1",
          sessionId: "sess-1",
          type: "user",
          role: "user",
          content: "unique sentinel phrase zebra-quartz",
          timestamp: "2026-12-27T10:05:00Z",
        });
        reopen.close();
        assert.equal(reinserted, false);
      } finally {
        res.store.close();
      }
    });
  });

  it("supports PAL lifecycle and refuses mutations in read-only mode", () => {
    withTempDir((dir) => {
      const dbPath = join(dir, "pal.db");
      const created = openMemoryModule({ path: dbPath, create: true });
      assertReady(created);
      let id: string;
      try {
        id = created.store.pal.add({ title: "verify module boundary", scope: dir });
        const open = created.store.pal.list({ scope: dir });
        assert.equal(open.length, 1);
        assert.equal(open[0]?.id, id);

        const view = created.store.pal.show(id);
        assert.ok(view);

        assert.equal(created.store.pal.done(id), true);
        assert.equal(created.store.pal.list({ scope: dir }).length, 0);
      } finally {
        created.store.close();
      }

      const ro = openMemoryModule({ path: dbPath, readOnly: true });
      assertReady(ro);
      try {
        assert.equal(ro.writable, false);
        assert.equal(ro.store.pal.list({ scope: dir, status: "closed" }).length, 1);
        assert.throws(() => ro.store.pal.add({ title: "should fail" }), /read-only/);
        assert.throws(() => ro.store.pal.done(id), /read-only/);
        assert.throws(
          () => ro.store.pal.forget(id, { expectedFrontier: "0".repeat(64) }),
          /read-only/,
        );
        assert.throws(() => ro.store.forget("msg-x"), /read-only/);
      } finally {
        ro.store.close();
      }
    });
  });
});
