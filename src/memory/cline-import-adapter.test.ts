import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clineImportAdapter } from "./cline-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-cline-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function writeTask(root: string, taskId: string, body: string): void {
  const taskDir = join(root, taskId);
  mkdirSync(taskDir, { recursive: true });
  writeFileSync(join(taskDir, "api_conversation_history.json"), body);
}

it("cline import adapter: reports missing when tasks dir does not exist", () => {
  withTempDir((dir) => {
    const res = clineImportAdapter.read({ sourceDir: join(dir, "tasks") });
    assert.equal(res.status, "missing");
  });
});

it("cline import adapter: reports ok when tasks dir is empty", () => {
  withTempDir((dir) => {
    const res = clineImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
      assert.equal(res.corruptLines, 0);
    }
  });
});

it("cline import adapter: reports corrupt when only malformed task json exists", () => {
  withTempDir((dir) => {
    writeTask(dir, "t-bad", "{not-json");
    const res = clineImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("cline import adapter: strips environment_details blocks and reads turns idempotently", () => {
  withTempDir((dir) => {
    writeTask(
      dir,
      "t-1",
      JSON.stringify([
        {
          role: "user",
          content: [
            { type: "text", text: "<environment_details>tabs</environment_details>" },
            { type: "text", text: "Fix the failing test" },
          ],
        },
        { role: "assistant", content: "Test fixed." },
      ]),
    );

    const first = clineImportAdapter.read({ sourceDir: dir });
    const second = clineImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.sessionId, "cline:t-1");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.content, "Fix the failing test");
    assert.equal(batch.messages[1]?.content, "Test fixed.");
  });
});
