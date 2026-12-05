import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  harnessPaths,
  pathsReadBy,
  pathsUnreadBy,
  readersOf,
  readsPath,
  shownPath,
  unreadByAll,
  unreadLabel,
  unreadPaths,
} from "./harness-paths.js";

describe("harness path table", () => {
  it("filters by surface, base and shape", () => {
    const skills = harnessPaths({ surface: "skills", base: "project" }).map((h) =>
      h.parts.join("/"),
    );
    assert.ok(skills.includes(".claude/skills"));
    assert.ok(skills.includes(".opencode/skills"));
    assert.ok(harnessPaths({ shape: "file" }).every((h) => h.shape === "file"));
    assert.ok(harnessPaths({ base: ["home", "codex-home"] }).every((h) => h.base !== "project"));
  });

  it("separates what a reader reads from what it is meant to read and does not", () => {
    const read = pathsReadBy("skill-posture", { surface: "skills", base: "project" });
    const unread = pathsUnreadBy("skill-posture", { surface: "skills", base: "project" });
    assert.ok(read.some((h) => h.parts.join("/") === ".claude/skills"));
    assert.ok(unread.some((h) => h.parts.join("/") === ".cursor/skills"));
    assert.equal(read.filter((h) => unread.includes(h)).length, 0);
  });

  it("applies a reader only to the surfaces it reads", () => {
    const mcp = harnessPaths({ surface: "mcp", base: "project" })[0]!;
    assert.equal(readersOf(mcp).includes("triage-instructions"), false);
    assert.equal(readsPath("triage-instructions", mcp), false);
  });

  it("shows paths from the project, the home directory or the Codex home", () => {
    const [codex] = harnessPaths({ surface: "skills", base: "codex-home" });
    assert.equal(shownPath(codex!), "~/.codex/skills");
    assert.equal(shownPath(codex!, "$CODEX_HOME"), "$CODEX_HOME/skills");
    const [user] = harnessPaths({ surface: "skills", base: "home" });
    assert.equal(shownPath(user!), "~/.claude/skills");
  });

  it("names a path no reader opens, with its harness and note", () => {
    const gemini = unreadPaths({ surface: "commands", base: "project" })[0]!;
    assert.equal(unreadByAll(gemini), true);
    assert.equal(
      unreadLabel(gemini),
      ".gemini/commands (Gemini CLI custom commands; `!{…}` in one runs shell)",
    );
    const claude = harnessPaths({ surface: "skills", base: "project" })[0]!;
    assert.equal(unreadByAll(claude), false);
  });
});
