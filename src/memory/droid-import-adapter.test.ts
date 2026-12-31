import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { droidImportAdapter } from "./droid-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-droid-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("droid import adapter: reports missing when projects dir does not exist", () => {
  withTempDir((dir) => {
    const res = droidImportAdapter.read({ sourceDir: join(dir, "projects") });
    assert.equal(res.status, "missing");
  });
});

it("droid import adapter: reports ok when projects dir is empty", () => {
  withTempDir((dir) => {
    const res = droidImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("droid import adapter: reports corrupt when only malformed jsonl exists", () => {
  withTempDir((dir) => {
    const proj = join(dir, "hash-a");
    mkdirSync(proj, { recursive: true });
    writeFileSync(join(proj, "bad.jsonl"), "{broken\n42\n");
    const res = droidImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 2);
    }
  });
});

it("droid import adapter: parses user and assistant jsonl turns idempotently", () => {
  withTempDir((dir) => {
    const proj = join(dir, "hash-a");
    mkdirSync(proj, { recursive: true });
    writeFileSync(
      join(proj, "s1.jsonl"),
      [
        JSON.stringify({
          type: "user",
          uuid: "u-1",
          timestamp: "2026-12-28T09:00:00Z",
          message: { role: "user", content: [{ type: "text", text: "Run build" }] },
        }),
        JSON.stringify({
          role: "assistant",
          content: "Build succeeded.",
        }),
      ].join("\n"),
    );
    const first = droidImportAdapter.read({ sourceDir: dir });
    const second = droidImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.sessionId, "droid:s1");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.uuid, "u-1");
    assert.equal(batch.messages[0]?.content, "Run build");
    assert.equal(batch.messages[1]?.content, "Build succeeded.");
  });
});

it("droid import adapter: reads the role when type names the kind of record", () => {
  withTempDir((dir) => {
    const proj = join(dir, "hash-a");
    mkdirSync(proj, { recursive: true });
    const line = { type: "message", message: { role: "user", content: "hello" } };
    writeFileSync(join(proj, "s.jsonl"), `${JSON.stringify(line)}\n`);
    const res = droidImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") assert.equal(res.sessions[0]?.messages[0]?.role, "user");
  });
});
