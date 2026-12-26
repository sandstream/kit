import { it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createCliContractFixture } from "../cli-contract.test-support.js";
import { waitedFor } from "./waiting.js";

it("says how long in the largest whole unit", () => {
  const now = Date.parse("2026-12-26T12:00:00Z");
  const since = (minutes: number) => new Date(now - minutes * 60_000).toISOString();
  assert.deepEqual(
    [0, 59, 60, 47 * 60, 72 * 60].map((m) => waitedFor(since(m), now)),
    ["0 min", "59 min", "1 h", "47 h", "3 days"],
  );
});

it("lists a waiting session end to end, removes it, and wires and unwires the hooks", (t) => {
  const f = createCliContractFixture();
  t.after(() => f.cleanup());
  const hook = (verb: string, payload: object) =>
    f.run(["memory", "hook", verb], JSON.stringify({ cwd: f.cwd, ...payload }));
  const asks = { hook_event_name: "Stop", last_assistant_message: "x\nneeds: answer — Which one?" };
  const wrote = hook("waiting-codex", { session_id: "s-1", ...asks });
  assert.equal(wrote.status, 0, wrote.stderr);
  assert.equal(wrote.stdout, "", "Codex shows what a hook prints");
  const list = f.run(["waiting"]);
  assert.match(list.stdout, /1 agent waits for you/);
  assert.match(list.stdout, /ANSWER[\s\S]*Codex[\s\S]*Which one\?[\s\S]*codex resume s-1/);
  assert.equal(JSON.parse(f.run(["waiting", "--json"]).stdout)[0].resume, "codex resume s-1");
  assert.match(f.run(["memory", "pal"]).stdout, /1 agent session\(s\) wait/);
  assert.match(f.run(["statusline"]).stdout, /waiting:1/);
  assert.equal(f.run(["waiting", "done", "2"]).status, 1);
  assert.equal(f.run(["waiting", "done", "1"]).status, 0);
  assert.match(f.run(["waiting"]).stdout, /No agent waits for you/);
  assert.equal(f.run(["waiting", "maybe"]).status, 2);

  assert.equal(f.run(["waiting", "on"]).status, 0);
  const settings = join(f.root, "home", ".claude", "settings.json");
  const events = () => Object.keys(JSON.parse(readFileSync(settings, "utf8")).hooks ?? {}).sort();
  assert.deepEqual(events(), ["Notification", "SessionEnd", "Stop", "UserPromptSubmit"]);
  assert.ok(existsSync(join(f.root, "home", ".codex", "hooks.json")));
  assert.equal(f.run(["waiting", "off"]).status, 0);
  assert.deepEqual(events(), []);
});
