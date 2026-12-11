import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { AI_SHARE_LABEL, measureAiShare, readCoauthorTools, toolsNamed } from "./scope-ai-share.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const tools = readCoauthorTools();

describe("kit scope --ai-share", () => {
  it("keeps one data file whose every tool cites a source and compiles", () => {
    assert.deepEqual(
      tools.map((tool) => tool.name),
      ["Claude", "Copilot", "Cursor", "Aider", "Codex", "Gemini", "Devin"],
    );
    for (const tool of tools) {
      assert.ok(tool.source.length > 20, tool.name);
      for (const pattern of tool.patterns) assert.doesNotThrow(() => new RegExp(pattern, "i"));
    }
  });

  it("names a tool by its address or model wording, never a person's first name", () => {
    assert.deepEqual(toolsNamed("Claude Opus 5.5 <noreply@anthropic.com>", tools), ["Claude"]);
    assert.deepEqual(toolsNamed("Claude <noreply@anthropic.com>", tools), ["Claude"]);
    assert.deepEqual(toolsNamed("Copilot <copilot@github.com>", tools), ["Copilot"]);
    assert.deepEqual(toolsNamed("Cursor Agent <cursoragent@cursor.com>", tools), ["Cursor"]);
    assert.deepEqual(toolsNamed("aider (gpt-4o) <noreply@aider.chat>", tools), ["Aider"]);
    assert.deepEqual(toolsNamed("Claude Dupont <claude@example.com>", tools), []);
    assert.deepEqual(toolsNamed("Devin Smith <devin@example.com>", tools), []);
    assert.deepEqual(toolsNamed("Jules Verne <jules@example.com>", tools), []);
  });

  it("measures the share of lines added by commits with an AI co-author trailer", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-ai-share-"));
    try {
      const env = { ...process.env, HOME: root, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "" };
      const git = (...args: string[]) =>
        execFileSync(
          "git",
          ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args],
          { cwd: root, env, encoding: "utf8" },
        ).trim();
      const commit = (file: string, lines: number, message: string) => {
        writeFileSync(join(root, file), "x\n".repeat(lines));
        git("add", file);
        git("commit", "-q", "-m", message);
      };
      git("init", "-q", "-b", "main");
      commit("base.txt", 3, "base");
      const base = git("rev-parse", "HEAD");
      commit("a.ts", 10, "feat: a\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>");
      commit("b.ts", 5, "feat: b\n\nCo-authored-by: Devin Smith <devin@example.com>");
      commit("c.ts", 5, "feat: c\n\nco-authored-by: aider (gpt-4o) <noreply@aider.chat>");
      const share = await measureAiShare(root, base, git("rev-parse", "HEAD"));
      assert.equal(share.label, AI_SHARE_LABEL);
      assert.equal(share.label, "lower bound: only commits that declare a co-author");
      assert.deepEqual(
        [share.linesAdded, share.aiLinesAdded, share.share, share.commits, share.aiCommits],
        [20, 15, 0.75, 3, 2],
      );
      assert.deepEqual(share.byTool, { Claude: 10, Aider: 5 });
    } finally {
      rmTemp(root);
    }
  });
});
