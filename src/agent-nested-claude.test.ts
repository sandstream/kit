import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { nestedClaudeProjects } from "./agent-nested-claude.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("nestedClaudeProjects", () => {
  it("lists folders below the root that hold .claude, and skips dependencies and dot folders", (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-nested-claude-"));
    t.after(() => rmTemp(root));
    for (const rel of [
      ".claude",
      "apps/web/.claude",
      "apps/api/src/.claude",
      "node_modules/x/.claude",
      ".claude/worktrees/a/.claude",
      "docs/.claude-not",
    ])
      mkdirSync(join(root, ...rel.split("/")), { recursive: true });
    assert.deepEqual(nestedClaudeProjects(root), ["apps/api/src", "apps/web"]);
  });

  it("returns nothing for a missing root", () => {
    assert.deepEqual(nestedClaudeProjects(join(tmpdir(), "kit-nested-claude-missing-x")), []);
  });
});
