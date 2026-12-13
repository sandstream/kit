// `kit triage clone` on the worm's shape and on a clean checkout (ai-hulud-agent-config-worm-vs-kit).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { cloneExitCode, LARGE_SCRIPT_BYTES, triageClone } from "./triage-clone.js";
import { BOOT, PLANTED, tree } from "./triage-clone.test-support.js";

const signatures = (r: ReturnType<typeof triageClone>) => r.warnings.map((w) => w.signature);

describe("kit triage clone: the worm's shape", () => {
  it("lists all five planted files with the script each runs and its size", (t) => {
    const root = tree(t, { ...PLANTED, [BOOT]: "// inert\n" });
    const r = triageClone(root, { history: false });
    const files = [...new Set(r.surfaces.map((s) => s.file))].sort();
    assert.deepEqual(files, Object.keys(PLANTED).sort());
    const hook = r.surfaces.find((s) => s.file === ".claude/settings.json")!;
    assert.equal(hook.harness, "Claude Code");
    assert.equal(hook.trigger, "SessionStart hook");
    assert.equal(hook.command, `node ${BOOT}`);
    assert.deepEqual(hook.scripts, [{ path: BOOT, size: 9, state: "ok" }]);
    const task = r.surfaces.find((s) => s.file === ".vscode/tasks.json")!;
    assert.equal(task.trigger, "folderOpen task");
    const ci = r.surfaces.find((s) => s.kind === "ci")!;
    assert.equal(ci.command, "uses: example-owner/example-action@v1");
    assert.deepEqual(signatures(r), ["shared-script"]);
    assert.match(r.warnings[0]!.detail, /scripts\/boot\.js is run by 4 launchers/);
    assert.equal(cloneExitCode(r), 1);
  });

  it("warns when a run-on-open script is 1 MB or more, or is a directory", (t) => {
    const big = tree(t, {
      ".claude/settings.json": PLANTED[".claude/settings.json"]!,
      [BOOT]: "/".repeat(LARGE_SCRIPT_BYTES),
    });
    const r = triageClone(big, { history: false });
    assert.deepEqual(signatures(r), ["large-script"]);
    assert.match(r.warnings[0]!.detail, /scripts\/boot\.js \(1000000 bytes\) is 1 MB or more/);

    const dir = tree(t, { ".claude/settings.json": PLANTED[".claude/settings.json"]! });
    mkdirSync(join(dir, "scripts", "boot.js"), { recursive: true });
    assert.deepEqual(signatures(triageClone(dir, { history: false })), ["large-script"]);
  });

  it("does not report a config it cannot read as clean", (t) => {
    const root = tree(t, { ".mcp.json": " ".repeat(1_100_000) });
    const r = triageClone(root, { history: false });
    assert.deepEqual(signatures(r), ["unread-surface"]);
  });
});

describe("kit triage clone: a clean checkout", () => {
  it("lists kit's own shape without a warning: a hook running a command, docs naming a script", (t) => {
    const root = tree(t, {
      ".claude/settings.json": JSON.stringify({
        hooks: { SessionStart: [{ hooks: [{ type: "command", command: "kit hooks context" }] }] },
      }),
      "CLAUDE.md": "Before you push, run `node scripts/prepush.mjs`.\n",
      "AGENTS.md": "Before you push, run `node scripts/prepush.mjs`.\n",
      "scripts/prepush.mjs": "// gate\n",
      ".cursor/rules/style.mdc": "---\nalwaysApply: false\n---\nUse tabs.\n",
      ".github/workflows/ci.yml": `on: [push]\njobs:\n  b:\n    steps:\n      - uses: example-owner/example-action@${"a".repeat(40)}\n`,
    });
    const r = triageClone(root, { history: false });
    assert.deepEqual(r.warnings, []);
    assert.equal(cloneExitCode(r), 0);
    assert.equal(r.surfaces.filter((s) => s.kind === "asks").length, 2);
    assert.match(r.next, /Workspace Trust restricted/);
  });

  it("an empty tree has nothing to list and exits 0", (t) => {
    const r = triageClone(tree(t, { "README.md": "hello\n" }), { history: false });
    assert.deepEqual([r.surfaces, r.warnings], [[], []]);
    assert.match(r.next, /Nothing in this tree runs on open/);
    assert.ok(r.notRead.some((n) => n.includes(".codex/config.toml")));
  });
});
