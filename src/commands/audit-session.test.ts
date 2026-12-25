import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { SessionAccount } from "../audit-session.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
const FORCE = ["git", "push", "--force", "origin", "main"].join(" ");

describe("kit audit session", () => {
  let dir = "";
  const kit = (args: string[], input = "") =>
    spawnSync(process.execPath, [CLI, ...args], {
      cwd: dir,
      input,
      encoding: "utf8",
      env: { ...process.env, HOME: dir, USERPROFILE: dir, KIT_NO_UPDATE_CHECK: "1" },
      timeout: 60_000,
    });
  const bash = (command: string, who: Record<string, string>) =>
    kit(["gate-bash"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, ...who }));

  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-audit-session-"));
    execFileSync("git", ["init", "-q", "-b", "topic", dir]);
    execFileSync("git", ["-C", dir, "remote", "add", "origin", "https://h.example/r.git"]);
    const main = { session_id: "s1" };
    const child = { ...main, agent_id: "a1", agent_type: "Explore" };
    assert.equal(bash(FORCE, { session_id: "s0" }).status, 2);
    assert.equal(bash("ls", main).status, 0);
    assert.equal(bash("git push https://u:not-a-real-one@h.example/r.git topic", main).status, 0);
    assert.equal(bash(FORCE, child).status, 2);
  });
  after(() => rmTemp(dir));

  it("groups the newest session's rows by agent, with no credential from a URL", () => {
    const run = kit(["audit", "session", "--json"]);
    const account = JSON.parse(run.stdout) as SessionAccount & { note: string };
    assert.equal(account.session, "s1");
    assert.deepEqual(
      account.agents.map((a) => [a.agent, a.refused.length, a.pushes]),
      [
        ["main session", 0, ["https://h.example/r.git topic"]],
        ["Explore (a1)", 1, []],
      ],
    );
    assert.doesNotMatch(run.stdout, /not-a-real-one/);
    assert.match(account.note, /not all that was done/);
  });
  it("prints the refusal, takes a session id, and says when there is no record", () => {
    assert.match(
      kit(["audit", "session"]).stdout,
      /Explore \(a1\).*1 refused[\s\S]*gate-bash: .*force/i,
    );
    assert.match(kit(["audit", "session", "s0"]).stdout, /main session.*1 refused/);
    assert.match(kit(["audit", "session", "s9"]).stdout, /no record: kit's gates wrote no row/);
  });
  it("counts a line it cannot read", () => {
    appendFileSync(join(dir, ".kit-audit.jsonl"), "{broken\n");
    assert.match(
      kit(["audit", "session", "s1"]).stdout,
      /1 line\(s\) of the log could not be read/,
    );
  });
});
