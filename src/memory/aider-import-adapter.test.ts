import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { aiderImportAdapter } from "./aider-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-aider-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("aider import adapter: reports missing when history file does not exist", () => {
  withTempDir((dir) => {
    const res = aiderImportAdapter.read({ sourceDir: join(dir, ".aider.chat.history.md") });
    assert.equal(res.status, "missing");
  });
});

it("aider import adapter: reports ok with zero sessions when history file is empty", () => {
  withTempDir((dir) => {
    const file = join(dir, ".aider.chat.history.md");
    writeFileSync(file, "");
    const res = aiderImportAdapter.read({ sourceDir: file });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
    }
  });
});

it("aider import adapter: parses sessions and user/assistant turns idempotently", () => {
  withTempDir((dir) => {
    const file = join(dir, ".aider.chat.history.md");
    writeFileSync(
      file,
      [
        "# aider chat started at 2026-12-28 08:00:00",
        "#### Add a test",
        "> Applied edit to foo.test.ts",
        "Added the unit test.",
      ].join("\n"),
    );

    const first = aiderImportAdapter.read({ sourceDir: file });
    const second = aiderImportAdapter.read({ sourceDir: file });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.project, dir);
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.role, "user");
    assert.equal(batch.messages[0]?.content, "Add a test");
    assert.equal(batch.messages[1]?.role, "assistant");
    assert.equal(batch.messages[1]?.content, "Added the unit test.");
  });
});
