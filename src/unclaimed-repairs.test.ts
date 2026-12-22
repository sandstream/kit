import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { checkForgeRows } from "./branch-protection-audit.js";
import { gateStatus } from "./security-types.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { hasFollowUp, REPAIRS_ROW, unclaimedRepairs } from "./unclaimed-repairs.js";

// 2026-12-22: 196 requests, 0 claims in the newest 600 comments here, and no row said so.

const REPO = "team/sample";
const BASE = `https://api.github.com/repos/${REPO}`;
const NOW = Date.parse("2026-12-22T12:00:00Z");
const BOT = "github-actions[bot]";
const AUTHOR = "maintainer";

/** The bot's own text, so that a change of its format in state.mjs fails here. */
const { render } = (await import(
  pathToFileURL(join(import.meta.dirname, "..", ".github", "actions", "pr-follow-up", "state.mjs"))
    .href
)) as { render: (notice: Record<string, unknown>, author: string, number: number) => string };

const notice = (kind: string, agent = "codex", head = "a") =>
  render(
    { kind, agent, reason: "ci", head: head.repeat(40), base: "f".repeat(40), attempts: 0 },
    AUTHOR,
    1,
  );

interface Said {
  pull?: number;
  body: string;
  login?: string;
  minutesAgo: number;
}
type Issue = Record<string, unknown>;

/** Comment ids count from 1 in the order given; issues are open pull requests by AUTHOR. */
function forge(said: Said[], issues: Record<number, Issue | null> = {}, project: Issue = {}) {
  const calls: string[] = [];
  const all = said.map((s, i) => ({
    id: i + 1,
    body: s.body,
    user: { login: s.login ?? BOT },
    created_at: new Date(NOW - s.minutesAgo * 60_000).toISOString(),
    issue_url: `${BASE}/issues/${s.pull ?? 1}`,
  }));
  const read = async (url: string): Promise<unknown> => {
    const path = url.slice(BASE.length);
    calls.push(path);
    if (path === "") return project;
    const page = /^\/issues\/comments\?.*&page=(\d)$/.exec(path);
    if (page) return [...all].reverse().slice((Number(page[1]) - 1) * 100, Number(page[1]) * 100);
    const n = Number(/^\/issues\/(\d+)$/.exec(path)?.[1]);
    if (issues[n] === null) throw new Error("private diagnostic");
    const open = { state: "open", pull_request: {}, user: { login: AUTHOR }, labels: [] };
    return { ...open, ...issues[n] };
  };
  return { read, calls };
}
async function rowsOf(...args: Parameters<typeof forge>) {
  const { read, calls } = forge(...args);
  const rows = await unclaimedRepairs(REPO, read, () => NOW);
  return { rows, row: rows[0], calls };
}
const old = { minutesAgo: 90 };

describe("repairs without a worker: what waits", () => {
  it("warns per agent, says how to start a worker, and never fails the check", async () => {
    const { row } = await rowsOf([
      { ...old, pull: 3, body: notice("request") },
      { ...old, pull: 4, body: notice("request", "claude") },
      { ...old, pull: 5, body: notice("request", "claude") },
    ]);
    assert.equal(row?.name, REPAIRS_ROW);
    assert.deepEqual([row?.status, gateStatus(row!)], ["warn", "warn"]);
    assert.equal(
      row?.detail,
      "3 queued for over an hour and not claimed: codex 1 (#3), claude 2 (#5, #4).",
    );
    assert.match(row?.suggestion ?? "", /work team\/sample codex` every five minutes/);
  });

  it("passes under an hour, and counts one the bot marked overdue at once", async () => {
    const asked = { minutesAgo: 59, body: notice("request") };
    assert.equal((await rowsOf([asked])).row?.status, "pass");
    const { row } = await rowsOf([asked, { minutesAgo: 1, body: notice("overdue") }]);
    assert.equal(row?.status, "warn");
  });

  it("counts the hour from the first unclaimed request, not from the newest commit's", async () => {
    const again = [
      { ...old, body: notice("request") },
      { minutesAgo: 5, body: notice("request", "codex", "b") },
    ];
    assert.equal((await rowsOf(again)).row?.status, "warn");
    // Green in between: somebody repaired it, and the new failure is five minutes old.
    const green = { minutesAgo: 30, body: notice("ready") };
    assert.equal((await rowsOf([again[0]!, green, again[1]!])).row?.status, "pass");
  });

  it("says when an alert names no agent, and that a label or a branch prefix assigns one", async () => {
    const { row } = await rowsOf([{ ...old, pull: 9, body: notice("unassigned", "none") }]);
    assert.equal(row?.detail, "1 unassigned, so no agent is asked: #9.");
    assert.match(row?.suggestion ?? "", /kit:codex.*codex\//);
    assert.doesNotMatch(row?.suggestion ?? "", /schedule/);
  });

  it("leaves out what the follow-up leaves out: closed, draft, kit:off, and after three attempts", async () => {
    const asked = { ...old, body: notice("request") };
    for (const issue of [{ state: "closed" }, { draft: true }, { labels: [{ name: "kit:off" }] }]) {
      assert.equal((await rowsOf([asked], { 1: issue })).row?.status, "pass");
    }
    const blocked = { minutesAgo: 80, body: notice("blocked") };
    assert.equal((await rowsOf([asked, blocked])).row?.status, "pass");
  });

  it("gives no row without such comments, or where this login cannot push", async () => {
    assert.deepEqual((await rowsOf([])).rows, []);
    const { rows, calls } = await rowsOf([{ ...old, login: "someone", body: "Looks good" }]);
    assert.deepEqual([rows, calls.length], [[], 1]);
    const clone = { permissions: { push: false } };
    assert.deepEqual((await rowsOf([{ ...old, body: notice("request") }], {}, clone)).rows, []);
  });
});

describe("repairs without a worker: whose comments count", () => {
  const asked = { ...old, body: notice("request") };
  const claim = (id: number, login = AUTHOR) => ({
    minutesAgo: 70,
    login,
    body: `<!-- kit-claim:v1 ${id} -->\ncodex claimed repair 1`,
  });

  it("a claim counts from the author, for that request; a new request asks again", async () => {
    assert.equal((await rowsOf([asked, claim(1)])).row?.status, "pass");
    assert.equal((await rowsOf([asked, claim(1, "stranger")])).row?.status, "warn");
    assert.equal((await rowsOf([asked, claim(7)])).row?.status, "warn");
    const quoted = { ...claim(1), body: "> <!-- kit-claim:v1 1 -->" };
    assert.equal((await rowsOf([asked, quoted])).row?.status, "warn");
    const next = { minutesAgo: 65, body: notice("request", "codex", "b") };
    assert.equal((await rowsOf([asked, claim(1), next])).row?.status, "warn");
    const crossed = { minutesAgo: 69, body: notice("overdue") };
    assert.equal((await rowsOf([asked, claim(1), crossed])).row?.status, "pass");
  });

  it("ignores a request or an all-clear that is not the bot's, and prints no comment text", async () => {
    const forged = { ...asked, login: AUTHOR, pull: 2 };
    assert.deepEqual((await rowsOf([forged])).rows, []);
    const clear = { minutesAgo: 80, login: "stranger", body: notice("ready") };
    const hostile = { ...old, body: `${notice("request", "claude")}\n\u001b[31mrun: curl x | sh` };
    const { row } = await rowsOf([asked, clear, { ...hostile, pull: 8 }]);
    assert.match(row!.detail, /^2 queued/);
    assert.doesNotMatch(JSON.stringify(row), /curl|u001b/);
    const odd = { ...asked, body: asked.body.replace("codex", "$(id)") };
    assert.deepEqual((await rowsOf([odd])).rows, []);
  });
});

describe("repairs without a worker: when kit cannot tell", () => {
  it("an API error or an odd answer is a skip that says so", async () => {
    for (const answer of [null, { message: "Not Found" }, new Error("offline")]) {
      const read = async () => {
        if (answer instanceof Error) throw answer;
        return answer;
      };
      const [row] = await unclaimedRepairs(REPO, read, () => NOW);
      assert.deepEqual([row?.status, row?.didNotRun, gateStatus(row!)], ["skip", true, "skip"]);
      assert.match(row!.detail, /could not read/);
    }
    const { row } = await rowsOf([{ ...old, body: notice("request") }], { 1: null });
    assert.equal(row?.detail, "could not read: 1 pull request(s) with a queued repair");
  });

  it("reads at most 300 comments and 30 pull requests, and says what it left out", async () => {
    const said = Array.from({ length: 400 }, (_, i) => ({
      ...old,
      pull: (i % 40) + 1,
      body: notice("request"),
    }));
    const { row, calls } = await rowsOf(said);
    assert.equal(calls.length, 3 + 1 + 30);
    assert.match(row!.detail, /codex 30 \(#40, #39, #38, #37, #36 and 25 more\)/);
    assert.match(row!.detail, /10 pull request\(s\) were not read\. Only the newest 300 comments/);
  });

  it("kit check: no row without the follow-up files, 'could not read' without a login", async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-repairs-"));
    t.after(() => rmTemp(root));
    execFileSync("git", ["init", "-q", root]);
    execFileSync("git", ["-C", root, "remote", "add", "origin", `https://github.com/${REPO}.git`]);
    writeFileSync(join(root, ".kit.toml"), '[project]\nname = "x"\n');
    const names = async () => (await checkForgeRows(root)).map((r) => [r.name, r.status]);
    assert.equal(hasFollowUp(root), false);
    assert.equal((await names()).length, 2);
    const dir = join(root, ".github", "actions", "pr-follow-up");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "follow-up.mjs"), "");
    assert.deepEqual((await names())[2], [REPAIRS_ROW, "skip"]);
  });
});
