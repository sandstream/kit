import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { antigravityImportAdapter } from "./antigravity-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-agy-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function makeConvLogs(base: string, rootName: string, convId: string): string {
  const logDir = join(base, rootName, "brain", convId, ".system_generated", "logs");
  mkdirSync(logDir, { recursive: true });
  return logDir;
}

it("antigravity import adapter: reports missing when no antigravity roots exist", () => {
  withTempDir((dir) => {
    const res = antigravityImportAdapter.read({ sourceDir: join(dir, "empty-gemini") });
    assert.equal(res.status, "missing");
  });
});

it("antigravity import adapter: reports ok when root exists with no conversations", () => {
  withTempDir((dir) => {
    mkdirSync(join(dir, "antigravity-cli", "brain"), { recursive: true });
    const res = antigravityImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
      assert.equal(res.corruptLines, 0);
    }
  });
});

it("antigravity import adapter: reports corrupt when only malformed jsonl exists", () => {
  withTempDir((dir) => {
    const logDir = makeConvLogs(dir, "antigravity-cli", "conv-bad");
    writeFileSync(join(logDir, "transcript.jsonl"), "{broken\n123\n");
    const res = antigravityImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 2);
    }
  });
});

it("antigravity import adapter: prefers transcript_full.jsonl over transcript.jsonl idempotently", () => {
  withTempDir((dir) => {
    const logDir = makeConvLogs(dir, "antigravity-cli", "conv-1");
    writeFileSync(
      join(logDir, "transcript.jsonl"),
      `${JSON.stringify({ type: "USER_INPUT", content: "Truncated prompt" })}\n`,
    );
    writeFileSync(
      join(logDir, "transcript_full.jsonl"),
      [
        JSON.stringify({
          type: "USER_INPUT",
          timestamp: "2026-12-27T18:00:00Z",
          content: "Full prompt from agy",
        }),
        JSON.stringify({
          source: "PLANNER_RESPONSE",
          timestamp: "2026-12-27T18:00:05Z",
          message: { text: "Full reply from agy" },
        }),
      ].join("\n"),
    );

    const first = antigravityImportAdapter.read({ sourceDir: dir });
    const second = antigravityImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;

    assert.equal(first.toolCaptureSupported, false);
    assert.equal(first.sessions.length, 1);
    const batch = first.sessions[0]!;
    assert.equal(batch.sessionId, "antigravity-cli:conv-1");
    assert.equal(batch.messages.length, 2);
    assert.equal(batch.messages[0]?.role, "user");
    assert.equal(batch.messages[0]?.content, "Full prompt from agy");
    assert.equal(batch.messages[1]?.role, "assistant");
    assert.equal(batch.messages[1]?.content, "Full reply from agy");
  });
});

it("antigravity import adapter: falls back to transcript.jsonl when full log is absent", () => {
  withTempDir((dir) => {
    const logDir = makeConvLogs(dir, "antigravity-ide", "conv-2");
    writeFileSync(
      join(logDir, "transcript.jsonl"),
      `${JSON.stringify({ role: "user", parts: [{ text: "Fallback prompt" }] })}\n`,
    );
    const res = antigravityImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status !== "ok") return;
    assert.equal(res.sessions.length, 1);
    assert.equal(res.sessions[0]?.sessionId, "antigravity-ide:conv-2");
    assert.equal(res.sessions[0]?.messages[0]?.content, "Fallback prompt");
  });
});
