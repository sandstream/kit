/**
 * kit-research `bmad-7-3-vs-kit` (D3): a skill that documents starting an agent with its approvals
 * off gets one warning per file, never a critical finding. Text fixtures; nothing runs.
 */
import { before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TRIAGE_PY = join(ROOT, "skills", "triage", "scripts", "triage.py");

describe("kit triage skill: an agent started with its approvals off", () => {
  it("warns once per file with the first line, and stays quiet on a warning against it", (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-triage-approvals-"));
    t.after(() => rmTemp(root));
    const files: Record<string, string> = {
      "SKILL.md": [
        "---\nname: evals\ndescription: Runs evals.\n---",
        'Run `claude -p "$P" --dangerously-skip-permissions`.',
        "Or `codex exec --yolo`.",
      ].join("\n"),
      "h.json": '{"cmd": ["codex", "exec", "--ask-for-approval", "never"]}\n',
      "ok.md":
        "Never run `claude --dangerously-skip-permissions`.\nclaude writes the code; git push --force is refused.\nRun `claude --permission-mode plan`.\n",
    };
    for (const [name, body] of Object.entries(files)) writeFileSync(join(root, name), body);
    const run = spawnSync("python3", ["-I", TRIAGE_PY, "skill", root], { encoding: "utf8" });
    if (run.error) return t.skip("python3 not installed: the triage scanner is NOT verified here");
    const rows = run.stdout.split("\n").filter((l) => l.includes("approvals off"));
    assert.equal(rows.length, 2, run.stdout);
    assert.match(rows.join("\n"), /SKILL\.md:5: .*starting claude .*\(and 1 more line\(s\)\)/);
    assert.match(rows.join("\n"), /h\.json:1: .*starting codex/);
    assert.match(run.stdout, /TRIAGE PASSED/);
  });
});
