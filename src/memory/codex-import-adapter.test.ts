import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { claudeImportAdapter } from "./claude-import-adapter.js";
import { codexImportAdapter } from "./codex-import-adapter.js";
import { runImportAdapters } from "./import-contract.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "kit-codex-adapter-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("codex import adapter (phase 3b)", () => {
  it("reports missing when the source directory does not exist", () => {
    withTempDir((dir) => {
      const res = codexImportAdapter.read({ sourceDir: join(dir, "nope") });
      assert.equal(res.status, "missing");
    });
  });

  it("reports ok with zero sessions when empty and declares tool capture unsupported", () => {
    withTempDir((dir) => {
      const res = codexImportAdapter.read({ sourceDir: dir });
      assert.equal(res.status, "ok");
      if (res.status === "ok") {
        assert.equal(res.sessions.length, 0);
        assert.equal(res.toolCaptureSupported, false);
        assert.equal(res.corruptLines, 0);
      }
    });
  });

  it("reports corrupt when only malformed lines exist", () => {
    withTempDir((dir) => {
      const dayDir = join(dir, "2026", "12", "27");
      mkdirSync(dayDir, { recursive: true });
      writeFileSync(join(dayDir, "rollout-bad.jsonl"), "{broken\n42\n");
      const res = codexImportAdapter.read({ sourceDir: dir });
      assert.equal(res.status, "corrupt");
      if (res.status === "corrupt") {
        assert.equal(res.corruptLines, 2);
      }
    });
  });

  it("normalizes Codex turns idempotently and skips non-user/assistant noise", () => {
    withTempDir((dir) => {
      const dayDir = join(dir, "2026", "12", "27");
      mkdirSync(dayDir, { recursive: true });
      const lines = [
        JSON.stringify({
          timestamp: "2026-12-27T11:00:00Z",
          type: "session_meta",
          payload: { id: "cx-1", cwd: "/repo/demo" },
        }),
        JSON.stringify({
          timestamp: "2026-12-27T11:00:01Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "developer",
            content: [{ type: "input_text", text: "System instruction" }],
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-27T11:00:02Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "Check git status" }],
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-27T11:00:05Z",
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "Working tree is clean." }],
          },
        }),
      ];
      writeFileSync(join(dayDir, "rollout-1.jsonl"), `${lines.join("\n")}\n`);

      const first = codexImportAdapter.read({ sourceDir: dir });
      const second = codexImportAdapter.read({ sourceDir: dir });
      assert.deepEqual(second, first);
      assert.equal(first.status, "ok");
      if (first.status !== "ok") return;

      assert.equal(first.toolCaptureSupported, false);
      assert.equal(first.sessions.length, 1);
      const batch = first.sessions[0]!;
      assert.equal(batch.sessionId, "cx-1");
      assert.equal(batch.project, "/repo/demo");
      assert.equal(batch.messages.length, 2);
      assert.equal(batch.messages[0]?.role, "user");
      assert.equal(batch.messages[0]?.content, "Check git status");
      assert.equal(batch.messages[1]?.role, "assistant");
      assert.equal(batch.messages[1]?.content, "Working tree is clean.");
      assert.equal(batch.firstMessageAt, "2026-12-27T11:00:02Z");
      assert.equal(batch.lastMessageAt, "2026-12-27T11:00:05Z");
    });
  });

  it("isolates Claude and Codex outcomes when run together", () => {
    withTempDir((dir) => {
      const results = runImportAdapters([claudeImportAdapter, codexImportAdapter], {
        sourceDir: dir,
      });
      assert.equal(results.length, 2);
      assert.deepEqual(
        results.map((r) => [r.source, r.status]),
        [
          ["claude-code", "ok"],
          ["codex", "ok"],
        ],
      );
      if (results[0]?.status === "ok" && results[1]?.status === "ok") {
        assert.equal(results[0].toolCaptureSupported, true);
        assert.equal(results[1].toolCaptureSupported, false);
      }
    });
  });
});
