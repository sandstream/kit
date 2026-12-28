import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { continueImportAdapter } from "./continue-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-continue-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("continue import adapter: reports missing when sessions dir does not exist", () => {
  withTempDir((dir) => {
    const res = continueImportAdapter.read({ sourceDir: join(dir, "sessions") });
    assert.equal(res.status, "missing");
  });
});

it("continue import adapter: reports ok when sessions dir is empty", () => {
  withTempDir((dir) => {
    const res = continueImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("continue import adapter: reports corrupt when only malformed json exists", () => {
  withTempDir((dir) => {
    writeFileSync(join(dir, "bad.json"), "{broken");
    const res = continueImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("continue import adapter: parses session turns idempotently and skips sessions.json", () => {
  withTempDir((dir) => {
    writeFileSync(join(dir, "sessions.json"), JSON.stringify([{ sessionId: "idx" }]));
    writeFileSync(
      join(dir, "c-1.json"),
      JSON.stringify({
        sessionId: "c-1",
        workspaceDirectory: "/repo/demo",
        history: [
          { message: { role: "system", content: "ignored" } },
          { message: { role: "user", content: [{ type: "text", text: "Check types" }] } },
          { message: { role: "assistant", content: "Types look clean." } },
        ],
      }),
    );

    const first = continueImportAdapter.read({ sourceDir: dir });
    const second = continueImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.sessionId, "continue:c-1");
    assert.equal(batch.project, "demo");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.content, "Check types");
    assert.equal(batch.messages[1]?.content, "Types look clean.");
  });
});
