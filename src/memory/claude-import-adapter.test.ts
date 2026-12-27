import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { claudeImportAdapter } from "./claude-import-adapter.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-claude-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("claude import adapter (phase 3a)", () => {
  it("reports missing when the source directory does not exist", () => {
    withTempDir((dir) => {
      const res = claudeImportAdapter.read({ sourceDir: join(dir, "nope") });
      assert.equal(res.status, "missing");
    });
  });

  it("reports ok with zero sessions when the directory is empty", () => {
    withTempDir((dir) => {
      const res = claudeImportAdapter.read({ sourceDir: dir });
      assert.equal(res.status, "ok");
      if (res.status === "ok") {
        assert.equal(res.sessions.length, 0);
        assert.equal(res.corruptLines, 0);
        assert.equal(res.toolCaptureSupported, true);
      }
    });
  });

  it("reports corrupt when only malformed lines exist", () => {
    withTempDir((dir) => {
      const proj = join(dir, "proj-a");
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, "sess.jsonl"), "{not json\n123\n");
      const res = claudeImportAdapter.read({ sourceDir: dir });
      assert.equal(res.status, "corrupt");
      if (res.status === "corrupt") {
        assert.equal(res.corruptLines, 2);
      }
    });
  });

  it("normalizes messages and tool inputs, skips injected records and deduplicates uuids", () => {
    withTempDir((dir) => {
      const proj = join(dir, "proj-a");
      mkdirSync(proj, { recursive: true });
      const lines = [
        JSON.stringify({
          type: "user",
          uuid: "u-1",
          sessionId: "s-1",
          timestamp: "2026-12-27T10:00:00Z",
          message: { role: "user", content: "Run tests please" },
        }),
        JSON.stringify({
          type: "user",
          uuid: "u-1",
          sessionId: "s-1",
          timestamp: "2026-12-27T10:00:00Z",
          message: { role: "user", content: "Duplicate message" },
        }),
        JSON.stringify({
          type: "user",
          uuid: "u-meta",
          sessionId: "s-1",
          isMeta: true,
          timestamp: "2026-12-27T10:00:01Z",
          message: { role: "user", content: "Injected meta prompt" },
        }),
        JSON.stringify({
          type: "assistant",
          uuid: "a-1",
          sessionId: "s-1",
          timestamp: "2026-12-27T10:00:05Z",
          message: {
            role: "assistant",
            model: "claude-test",
            content: [
              { type: "text", text: "Running npm test." },
              { type: "tool_use", name: "Bash", input: { command: "npm test" } },
            ],
          },
        }),
      ];
      writeFileSync(join(proj, "s-1.jsonl"), `${lines.join("\n")}\n`);

      const first = claudeImportAdapter.read({ sourceDir: dir });
      const second = claudeImportAdapter.read({ sourceDir: dir });
      assert.deepEqual(second, first);
      assert.equal(first.status, "ok");
      if (first.status !== "ok") return;

      assert.equal(first.sessions.length, 1);
      const batch = first.sessions[0]!;
      assert.equal(batch.messages.length, 2);
      assert.equal(batch.messages[0]?.uuid, "u-1");
      assert.equal(batch.messages[0]?.content, "Run tests please");
      assert.equal(batch.messages[1]?.uuid, "a-1");
      assert.equal(batch.tools.length, 1);
      assert.equal(batch.tools[0]?.toolName, "Bash");
      assert.equal(batch.tools[0]?.toolInput, JSON.stringify({ command: "npm test" }));
      assert.equal(batch.firstMessageAt, "2026-12-27T10:00:00Z");
      assert.equal(batch.lastMessageAt, "2026-12-27T10:00:05Z");
    });
  });
});
