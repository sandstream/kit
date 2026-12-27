import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { geminiImportAdapter } from "./gemini-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-gemini-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("gemini import adapter: reports missing when directory does not exist", () => {
  withTempDir((dir) => {
    const res = geminiImportAdapter.read({ sourceDir: join(dir, "missing") });
    assert.equal(res.status, "missing");
  });
});

it("gemini import adapter: reports ok when empty and tool capture unsupported", () => {
  withTempDir((dir) => {
    const res = geminiImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "ok");
    if (res.status === "ok") {
      assert.equal(res.sessions.length, 0);
      assert.equal(res.toolCaptureSupported, false);
      assert.equal(res.corruptLines, 0);
    }
  });
});

it("gemini import adapter: reports corrupt when only malformed json exists", () => {
  withTempDir((dir) => {
    const proj = join(dir, "hash-a");
    mkdirSync(proj, { recursive: true });
    writeFileSync(join(proj, "logs.json"), "{not-json");
    const res = geminiImportAdapter.read({ sourceDir: dir });
    assert.equal(res.status, "corrupt");
    if (res.status === "corrupt") {
      assert.equal(res.corruptLines, 1);
    }
  });
});

it("gemini import adapter: parses logs.json and checkpoint history idempotently", () => {
  withTempDir((dir) => {
    const proj = join(dir, "hash-a");
    mkdirSync(proj, { recursive: true });
    writeFileSync(
      join(proj, "logs.json"),
      JSON.stringify([
        {
          sessionId: "s1",
          messageId: 1,
          timestamp: "2026-12-27T12:00:00Z",
          type: "user",
          message: "Hello Gemini",
        },
        {
          sessionId: "s1",
          messageId: 2,
          timestamp: "2026-12-27T12:00:02Z",
          type: "model",
          message: "Hi there!",
        },
      ]),
    );
    writeFileSync(
      join(proj, "checkpoint-demo.json"),
      JSON.stringify({
        history: [
          {
            role: "user",
            parts: [
              { text: "This is the Gemini CLI. We are setting up the context for our chat." },
            ],
          },
          { role: "user", parts: [{ text: "Summarize README" }] },
          { role: "model", parts: [{ text: "Summary text" }] },
        ],
      }),
    );

    const first = geminiImportAdapter.read({ sourceDir: dir });
    const second = geminiImportAdapter.read({ sourceDir: dir });
    assert.deepEqual(second, first);
    assert.equal(first.status, "ok");
    if (first.status !== "ok") return;

    assert.equal(first.toolCaptureSupported, false);
    assert.equal(first.sessions.length, 2);
    const cp = first.sessions.find((s) => s.sessionId === "gemini:checkpoint-demo");
    assert.ok(cp);
    assert.equal(cp.messages.length, 2);
    assert.equal(cp.messages[0]?.content, "Summarize README");
  });
});
