/** Invisible characters in agent instruction files (kit-research decision-sweep-2026-12-21, B345). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { invisibleLines, invisibleRuleWriteRefusal } from "./instruction-invisible.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

describe("invisible characters in instruction text", () => {
  it("names the line and the code points", () => {
    assert.deepEqual(invisibleLines("a\nb\u200Bc\u200B\nd\u2066e\n\u{E0041}"), [
      { line: 2, codes: ["U+200B"] },
      { line: 3, codes: ["U+2066"] },
      { line: 4, codes: ["U+E0041"] },
    ]);
  });

  it("accepts emoji, scripts that need joiners, and an opening byte order mark", () => {
    const text =
      "\u{FEFF}# Rules\n\u26A0\u{FE0F} care\n\u{1F468}\u200D\u{1F469}\n\u0645\u06CC\u200C\u062E\n";
    assert.deepEqual(invisibleLines(text), []);
    assert.deepEqual(invisibleLines("a\n\u{FEFF}b"), [{ line: 2, codes: ["U+FEFF"] }]);
  });

  it("refuses the write only for a file agents read as instructions", () => {
    const at = (path: string) => invisibleRuleWriteRefusal(path, "x\u200By", tmpdir());
    for (const p of [
      "CLAUDE.md",
      "sub/AGENTS.md",
      ".cursor/rules/a.mdc",
      ".claude/skills/a/SKILL.md",
    ])
      assert.match(at(p) ?? "", /U\+200B/, p);
    assert.equal(at("README.md"), null);
    assert.equal(invisibleRuleWriteRefusal("CLAUDE.md", "plain", tmpdir()), null);
  });
});

describe("gate-env and invisible characters", () => {
  const run = (t: { after(fn: () => void): void }, tool_input: object) => {
    const home = mkdtempSync(join(tmpdir(), "kit-invisible-"));
    t.after(() => rmTemp(home));
    return spawnSync(process.execPath, [CLI, "gate-env"], {
      cwd: home,
      input: JSON.stringify({ tool_name: "Write", tool_input }),
      encoding: "utf8",
      env: { ...process.env, HOME: home, USERPROFILE: home, KIT_NON_INTERACTIVE: "1" },
    });
  };

  it("refuses a Write and an Edit that add one, and lets the plain text through", (t) => {
    const write = run(t, { file_path: "CLAUDE.md", content: "Be kind\u200B." });
    assert.equal(write.status, 2, write.stderr);
    assert.match(write.stderr, /invisible characters \(U\+200B\).*write it without them/);
    const edit = run(t, { file_path: "AGENTS.md", old_string: "a", new_string: "a\u202E" });
    assert.equal(edit.status, 2, edit.stderr);
    assert.equal(run(t, { file_path: "CLAUDE.md", content: "Be kind." }).status, 0);
    assert.equal(run(t, { file_path: "notes.md", content: "a\u200Bb" }).status, 0);
  });
});
