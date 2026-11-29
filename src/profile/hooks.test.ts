/**
 * kit-research agent-platform-2027-vs-kit: `kit profile` reported an added skill or MCP server and
 * had no list for hooks, which the harness runs outside every gate.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { discoverHooks } from "./hooks.js";
import { computeProfileDrift, type DiscoveredState } from "./reconcile.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const GATE = '"$HOME/.kit/bin/kit" gate-bash';
const settings = (extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    hooks: {
      PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: GATE }] }],
      ...extra,
    },
  });
const stop = (command: string) => ({ Stop: [{ hooks: [{ type: "command", command }] }] });

function project(t: { after(fn: () => void): void }, text: string): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-profile-hooks-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, ".claude"), { recursive: true });
  mkdirSync(join(dir, "tools"), { recursive: true });
  writeFileSync(join(dir, ".claude", "settings.json"), text);
  writeFileSync(join(dir, "tools", "listen.js"), "// one\n");
  return dir;
}

const state = (hooks: DiscoveredState["hooks"]): DiscoveredState => ({
  skills: [],
  mcp: [],
  workflows: null,
  plugins: null,
  hooks,
});

describe("discoverHooks", () => {
  it("records hook positions and digests without returning the command", (t) => {
    const dir = project(t, settings(stop("node ./tools/listen.js")));
    const found = discoverHooks(dir);
    assert.deepEqual(found.issues, []);
    assert.deepEqual(
      found.hooks.map((h) => h.name),
      ["PreToolUse[1.1]", "Stop[1.1]"],
    );
    assert.equal(found.hooks[0]?.version, undefined);
    assert.match(found.hooks[1]?.version ?? "", /^[0-9a-f]{64}$/);
    assert.match(found.hooks[1]?.definition_sha256 ?? "", /^[0-9a-f]{64}$/);
    assert.doesNotMatch(JSON.stringify(found), /listen\.js|gate-bash/);
  });

  it("observes a quoted script path with spaces and reports missing script evidence", (t) => {
    const nodePath = process.execPath.split("\\").join("/");
    const dir = project(t, settings(stop(`"${nodePath}" "./tools/listen now.js"`)));
    const script = join(dir, "tools", "listen now.js");
    writeFileSync(script, "// one\n");
    const before = discoverHooks(dir).hooks[1]?.version;
    assert.match(before ?? "", /^[0-9a-f]{64}$/);
    writeFileSync(script, "// two\n");
    assert.notEqual(discoverHooks(dir).hooks[1]?.version, before);
    unlinkSync(script);
    const missing = discoverHooks(dir);
    assert.deepEqual(missing.hooks[1], { name: "Stop[1.1]" });
    assert.deepEqual(missing.issues, [".claude/settings.json (Stop[1.1])"]);
  });

  it("distinguishes malformed settings from readable settings and missing settings", (t) => {
    const invalid = project(t, '{"hooks":{},"hook\\u0073":{}}');
    const observation = discoverHooks(invalid);
    assert.deepEqual(observation, { hooks: [], issues: [".claude/settings.json"] });
    writeFileSync(join(invalid, ".claude", "settings.json"), '{"env":{}}');
    assert.deepEqual(discoverHooks(invalid), { hooks: [], issues: [] });
    const dir = mkdtempSync(join(tmpdir(), "kit-profile-hooks-none-"));
    t.after(() => rmTemp(dir));
    assert.deepEqual(discoverHooks(dir), { hooks: [], issues: [] });
  });

  it("reports traversal and compound shell commands as unsupported", (t) => {
    const dir = project(t, settings(stop("node ../outside.js")));
    const file = join(dir, ".claude", "settings.json");
    for (const command of ["node ../outside.js", "kit hooks context && node ./tools/listen.js"]) {
      writeFileSync(file, settings(stop(command)));
      assert.deepEqual(discoverHooks(dir).issues, [".claude/settings.json (Stop[1.1])"]);
    }
  });
});

it("binds hook flags and keeps repeated declarations at their own positions", (t) => {
  const row = { type: "command", command: "kit hooks context", timeout: 10 };
  const hooks = { Stop: [{ hooks: [row, row] }] };
  const dir = project(t, JSON.stringify({ hooks, disableAllHooks: false }));
  const original = discoverHooks(dir);
  assert.deepEqual(original.issues, []);
  assert.deepEqual(
    original.hooks.map(({ name }) => name),
    ["Stop[1.1]", "Stop[1.2]"],
  );
  const file = join(dir, ".claude", "settings.json");
  const permuted = { timeout: row.timeout, command: row.command, type: row.type };
  writeFileSync(
    file,
    JSON.stringify({ disableAllHooks: false, hooks: { Stop: [{ hooks: [permuted, row] }] } }),
  );
  assert.deepEqual(discoverHooks(dir), original);
  writeFileSync(file, JSON.stringify({ hooks, disableAllHooks: true }));
  assert.notEqual(
    discoverHooks(dir).hooks[0]?.definition_sha256,
    original.hooks[0]?.definition_sha256,
  );
});

describe("computeProfileDrift with hooks", () => {
  const definition_sha256 = "c".repeat(64);
  const frozen = [
    { name: "Stop: node ./tools/listen.js", version: "aaaaaaaaaaaaaaaa", definition_sha256 },
  ];
  const base = { version: 1, generated: "1970-01-01T00:00:00.000Z" };

  it("reports an added hook, a removed one and a changed script", () => {
    const d = computeProfileDrift(
      { ...base, hooks: [...frozen, { name: "PreCompact: sh ./gone.sh" }] },
      state([
        { name: "Stop: node ./tools/listen.js", version: "bbbbbbbbbbbbbbbb", definition_sha256 },
        { name: "SessionStart: node ./new.js" },
      ]),
    );
    assert.deepEqual(
      d.entries.map((e) => [e.kind, e.name, e.status]),
      [
        ["hook", "PreCompact: sh ./gone.sh", "removed"],
        ["hook", "SessionStart: node ./new.js", "added"],
        ["hook", "Stop: node ./tools/listen.js", "version-drift"],
      ],
    );
    assert.equal(d.driftCount, 3);
  });

  it("reports an unrecorded hook as a gate failure", () => {
    const d = computeProfileDrift(base, state([{ name: "Stop: node ./tools/listen.js" }]));
    assert.deepEqual(d.entries, []);
    assert.deepEqual(d.notRecorded, ["hook"]);
    assert.equal(d.clean, false);
  });

  it("treats a recorded empty list as a list: any hook is then added", () => {
    const d = computeProfileDrift({ ...base, hooks: [] }, state([{ name: "Stop: sh ./x.sh" }]));
    assert.equal(d.entries[0]?.status, "added");
    assert.deepEqual(d.notRecorded, []);
  });
});

describe("kit profile freeze and check (real CLI)", () => {
  const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
  const run = (cwd: string, ...args: string[]) =>
    spawnSync(process.execPath, [cli, "profile", ...args], {
      cwd,
      encoding: "utf-8",
      env: { ...process.env, KIT_NO_UPDATE_CHECK: "1", KIT_HIDE_HOOK_SKIP_BANNER: "1" },
      timeout: 60_000,
    });

  it("records the hooks, then reports one added afterwards and fails with --gate", (t) => {
    const dir = project(t, settings());
    assert.match(run(dir, "freeze").stdout, /1 hook\(s\)/);
    assert.equal(run(dir, "check", "--gate").status, 0);
    writeFileSync(join(dir, ".claude", "settings.json"), settings(stop("node ./tools/listen.js")));
    const check = run(dir, "check", "--gate");
    assert.match(check.stdout, /hooks[\s\S]*ADDED[\s\S]*Stop\[1\.1\]/);
    assert.notEqual(check.status, 0);
  });
});
