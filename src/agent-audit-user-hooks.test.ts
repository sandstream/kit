/**
 * kit-research `100x-engineer-skill-vs-kit`: a user-level `PreToolUse` hook with no malware shape got
 * no row from `kit agent-audit`, and a second hook added to `~/.claude/settings.json` later was not
 * reported by the user-level baseline. Each user-level hook is now listed, and the baseline covers
 * the hooks in the user-level hook files.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { runUserAgentAudit } from "./agent-audit-user.js";
import { userSurfaceDriftRows } from "./user-surface-drift.js";
import { hookEntries, MAX_COMMAND, shownCommand } from "./agent-audit-user-hooks.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function scratch(t: { after(fn: () => void): void }) {
  const base = mkdtempSync(join(tmpdir(), "kit-user-hooks-"));
  t.after(() => rmTemp(base));
  const home = join(base, "home");
  const project = join(base, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  return { home, project };
}

function write(path: string, body: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body);
}

const group = (command: string, matcher?: string) => ({
  ...(matcher ? { matcher } : {}),
  hooks: [{ type: "command", command }],
});

const settings = (hooks: Record<string, unknown[]>, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ ...extra, hooks });

describe("user-level hook inventory", () => {
  it("lists a user-level hook in ~/.claude/settings.json that has no malware shape", (t) => {
    const { home, project } = scratch(t);
    write(
      join(home, ".claude", "settings.json"),
      settings({ PreToolUse: [group("example-tool hook claude", "Bash")] }),
    );
    const rows = runUserAgentAudit(project, home, {});
    const row = rows.find((r) => r.name.includes("~/.claude/settings.json PreToolUse [Bash]"));
    assert.ok(row, rows.map((r) => r.name).join("\n"));
    assert.equal(row.status, "pass");
    assert.match(row.name, /Claude Code hook/);
    assert.match(row.detail, /`example-tool hook claude` on PreToolUse for "Bash"/);
  });

  it("lists Codex's user-level hooks.json, and numbers two hooks on one event", (t) => {
    const { home, project } = scratch(t);
    write(
      join(home, ".codex", "hooks.json"),
      settings({ SessionStart: [group("example-a"), group("example-b")] }),
    );
    const names = runUserAgentAudit(project, home, {}).map((r) => r.name);
    assert.ok(
      names.includes("user-level Codex hook ~/.codex/hooks.json SessionStart"),
      names.join("\n"),
    );
    assert.ok(names.includes("user-level Codex hook ~/.codex/hooks.json SessionStart #2"));
  });

  it("is listed when the audit runs from the home directory too", (t) => {
    const { home } = scratch(t);
    write(join(home, ".claude", "settings.json"), settings({ Stop: [group("example-tool")] }));
    const names = runUserAgentAudit(home, home, {}).map((r) => r.name);
    assert.ok(
      names.some((n) => n.includes("~/.claude/settings.json Stop")),
      names.join("\n"),
    );
  });
});

describe("user-level baseline covers hooks", () => {
  it("reports a hook added to ~/.claude/settings.json since the baseline", (t) => {
    const { home } = scratch(t);
    const file = join(home, ".claude", "settings.json");
    write(file, settings({ PreToolUse: [group("example-tool hook claude", "Bash")] }));
    write(join(home, ".claude", "CLAUDE.md"), "# notes\n");
    assert.match(userSurfaceDriftRows(home, {}, true)[0]?.detail ?? "", /baseline recorded/);
    write(
      file,
      settings({
        PreToolUse: [group("example-tool hook claude", "Bash"), group("example-other", "Bash")],
        SessionStart: [group("example-start")],
      }),
    );
    const [row] = userSurfaceDriftRows(home, {}, true);
    assert.equal(row?.status, "warn");
    assert.match(row?.detail ?? "", /changed ~\/\.claude\/settings\.json/);
  });

  it("does not report a settings change outside the hooks", (t) => {
    const { home } = scratch(t);
    const file = join(home, ".claude", "settings.json");
    const hooks = { PreToolUse: [group("example-tool", "Bash")] };
    write(file, settings(hooks, { model: "a" }));
    userSurfaceDriftRows(home, {}, true);
    write(file, settings(hooks, { model: "b" }));
    assert.match(userSurfaceDriftRows(home, {}, true)[0]?.detail ?? "", /unchanged/);
  });
});

describe("hookEntries", () => {
  it("reads nested groups with a matcher and flat entries", () => {
    const json = JSON.stringify({
      hooks: { PreToolUse: [group("a", "Bash")], subagentStart: [{ command: "b" }] },
    });
    assert.deepEqual(hookEntries(json), [
      { event: "PreToolUse", matcher: "Bash", command: "a" },
      { event: "subagentStart", command: "b" },
    ]);
  });

  it("reads nothing from invalid JSON or a file with no hooks", () => {
    assert.deepEqual(hookEntries("{"), []);
    assert.deepEqual(hookEntries(JSON.stringify({ model: "a" })), []);
  });
});

describe("shownCommand", () => {
  it("puts the command on one line, without control characters, and cuts it", () => {
    assert.equal(shownCommand("a\n\tb\u001b[0m"), "a b [0m");
    const long = shownCommand("x".repeat(MAX_COMMAND + 50));
    assert.equal(long.length, MAX_COMMAND);
    assert.ok(long.endsWith("…"));
  });

  it("redacts a token-shaped value", () => {
    const token = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("");
    assert.ok(!shownCommand(`example-tool --token ${token}`).includes(token));
  });
});
