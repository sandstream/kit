import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import type { DatabaseSync } from "node:sqlite";
import { captureFixture } from "../insight/capture-coverage.test-support.js";
import { cmdInsight } from "./insight.js";

let n = 0;
function call(
  db: DatabaseSync,
  harness: string,
  cwd: string,
  command: string,
  outcome = "returned",
) {
  const id = `m${n++}`;
  const session = `${harness}:${cwd}`;
  db.prepare("INSERT OR IGNORE INTO sessions (session_id, harness) VALUES (?, ?)").run(
    session,
    harness,
  );
  db.prepare(
    "INSERT INTO messages (uuid, session_id, type, cwd) VALUES (?, ?, 'assistant', ?)",
  ).run(id, session, cwd);
  if (harness === "antigravity") return;
  const [tool, input] =
    harness === "codex" ? ["exec_command", { cmd: command }] : ["Bash", { command }];
  db.prepare(
    "INSERT INTO tool_uses (message_uuid, session_id, tool_name, tool_input, call_id, outcome) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(id, session, tool, JSON.stringify(input), id, outcome);
}

async function run(t: TestContext, ...flags: string[]): Promise<string> {
  process.argv = ["node", "kit", "insight", "commands", ...flags];
  const lines: string[] = [];
  const log = t.mock.method(console, "log", (...values: unknown[]) => lines.push(values.join(" ")));
  assert.equal(await cmdInsight(), true);
  log.mock.restore();
  return lines.join("\n");
}

it("insight commands reports this project's agents, and --all every project's", async (t) => {
  const { db, project, root } = await captureFixture(t);
  mkdirSync(join(project, ".git"));
  mkdirSync(join(project, "src"));
  writeFileSync(
    join(project, "CLAUDE.md"),
    "Start: `kit check`, then `kit fix`. Hook: `kit gate-bash`.\n",
  );
  call(db, "claude-code", join(project, "src"), "kit check --token SECRETVALUE");
  call(db, "claude-code", project, "kit triage npm x", "denied");
  call(db, "codex", project, "kit triage npm x");
  call(db, "antigravity", project, "");
  call(db, "claude-code", join(root, "other"), "kit map");

  const json = JSON.parse(await run(t, "--json"));
  assert.deepEqual(json.harnesses["claude-code"].commands, { check: 1 });
  assert.deepEqual(json.harnesses["claude-code"].namedButNotRun, {
    file: "CLAUDE.md",
    commands: ["fix"],
  });
  assert.deepEqual(json.harnesses.codex.commands, { triage: 1 });
  assert.equal(json.harnesses.antigravity.captured, false);
  assert.ok(json.neverRun.includes("map"));
  assert.ok(!json.neverRun.includes("gate-bash"), "a hook protocol is not a command to miss");

  const text = await run(t);
  assert.match(text, /named in CLAUDE\.md but not run: fix/);
  assert.match(text, /antigravity[\s\S]*unknown/);
  assert.ok(!text.includes("SECRETVALUE"), "arguments stay out of the report");
  assert.ok(!text.includes(root), "paths stay out of the report");

  const all = JSON.parse(await run(t, "--all", "--json"));
  assert.deepEqual(all.harnesses["claude-code"].commands, { check: 1, map: 1 });
  assert.equal(all.harnesses["claude-code"].namedButNotRun, undefined);
});

it("insight commands says so when nothing is indexed here", async (t) => {
  await captureFixture(t);
  assert.match(await run(t), /no indexed sessions here/);
  assert.equal(JSON.parse(await run(t, "--json")).skipped, true);
});
