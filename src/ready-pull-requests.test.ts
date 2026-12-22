import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { gateStatus } from "./security-types.js";
import { READY_PRS_ROW, readyLimit, readyPullRequests } from "./ready-pull-requests.js";

// kit-research software-singularity-vs-kit, D2: 15 to 18 finished pull requests waited for the
// owner on 2026-12-22 and no row of `kit check` said so.

const BASE = "https://api.github.com/repos/team/sample";
const NOW = Date.parse("2026-12-22T12:00:00Z");

interface Fake {
  draft?: boolean;
  state?: string;
  mergeable?: boolean | null;
  runs?: unknown[];
  total?: number;
  status?: unknown;
}
const run = (conclusion: string | null) => ({
  status: conclusion ? "completed" : "queued",
  conclusion,
});

/** A GitHub that holds these pull requests, oldest first: #1 opened 100 h ago, #2 99 h ago, … */
function forge(pulls: Fake[], project: unknown = { permissions: { push: true } }) {
  const calls: string[] = [];
  const sha = (i: number) => String(i).padStart(40, "a");
  const read = async (url: string): Promise<unknown> => {
    calls.push(url.slice(BASE.length));
    const path = url.slice(BASE.length);
    if (path === "") return project;
    if (path.startsWith("/pulls?")) {
      return pulls.slice(0, 30).map((p, i) => ({
        number: i + 1,
        draft: p.draft === true,
        created_at: new Date(NOW - (100 - i) * 3_600_000).toISOString(),
      }));
    }
    const pull = /^\/pulls\/(\d+)$/.exec(path);
    if (pull) {
      const p = pulls[Number(pull[1]) - 1]!;
      const mergeable = p.mergeable === undefined ? true : p.mergeable;
      return {
        mergeable,
        mergeable_state: p.state ?? "clean",
        head: { sha: sha(Number(pull[1])) },
      };
    }
    const commit = /^\/commits\/a*(\d+)\/(check-runs|status)/.exec(path);
    if (commit) {
      const p = pulls[Number(commit[1]) - 1]!;
      const runs = p.runs ?? [run("success"), run("neutral"), run("skipped")];
      return commit[2] === "status"
        ? (p.status ?? { state: "pending", total_count: 0 })
        : { total_count: p.total ?? runs.length, check_runs: runs };
    }
    throw new Error(`unexpected ${path}`);
  };
  return { calls, read };
}
const many = (n: number, pull: Fake = {}): Fake[] => Array.from({ length: n }, () => pull);
const rowOf = async (pulls: Fake[], limit = 8, project?: unknown) => {
  const { read, calls } = forge(pulls, project);
  const rows = await readyPullRequests(BASE, limit, read, () => NOW);
  return { row: rows[0], rows, calls };
};

describe("finished pull requests waiting: the count", () => {
  it("warns above the limit, oldest first, by number and age, and never fails the check", async () => {
    const { row } = await rowOf(many(9));
    assert.equal(row?.name, READY_PRS_ROW);
    assert.equal(row?.status, "warn");
    assert.equal(gateStatus(row!), "warn");
    assert.match(
      row!.detail,
      /^9 wait for a person, and the limit is 8\. Oldest first: #1 \(4 d\), #2/,
    );
    assert.match(row!.suggestion ?? "", /max_ready_prs/);
  });

  it("at the limit it passes after one request", async () => {
    const { row, calls } = await rowOf(many(8));
    assert.equal(row?.status, "pass");
    assert.equal(calls.length, 1);
  });

  it("gives no row when nothing is open, or only drafts", async () => {
    assert.deepEqual((await rowOf([])).rows, []);
    assert.deepEqual((await rowOf(many(12, { draft: true }))).rows, []);
  });

  it("gives no row where this login cannot merge (a clone of someone else's project)", async () => {
    const { rows, calls } = await rowOf(many(12), 8, { permissions: { push: false } });
    assert.deepEqual(rows, []);
    assert.equal(calls.length, 2);
  });

  it("does not count a red, pending, conflicting or draft one, and says how many there are", async () => {
    const { row } = await rowOf([
      ...many(8),
      { state: "unstable" },
      { state: "blocked", runs: [run("success"), run("failure")] },
      { state: "blocked", runs: [run(null)] },
      { state: "dirty", mergeable: false },
      { draft: true },
    ]);
    assert.equal(row?.status, "pass");
    assert.match(
      row!.detail,
      /8 finished, and the limit is 8\. Of the rest: 3 with a check pending or failing, 1 with a conflict, 1 draft/,
    );
  });

  it("reads the checks behind `blocked` and `behind`: only a review missing counts as finished", async () => {
    assert.equal((await rowOf(many(9, { state: "blocked" }))).row?.status, "warn");
    assert.equal((await rowOf(many(9, { state: "behind" }))).row?.status, "warn");
    const red = { state: "blocked", status: { state: "failure", total_count: 1 } };
    assert.equal((await rowOf(many(9, red))).row?.status, "pass");
    assert.equal((await rowOf(many(9, { state: "blocked", runs: [] }))).row?.status, "pass");
  });

  it("reads the threshold as a whole number from 0, else the default 8", () => {
    assert.deepEqual([3, 0, undefined, -1, 2.5, "4"].map(readyLimit), [3, 0, 8, 8, 8, 8]);
  });
});

describe("finished pull requests waiting: when kit cannot tell", () => {
  it("an API error or an odd answer is a skip that says so, never a pass or a failure", async () => {
    for (const read of [
      async () => null,
      async () => ({ message: "Not Found" }),
      async () => {
        throw new Error("offline");
      },
    ]) {
      const [row] = await readyPullRequests(BASE, 8, read, () => NOW);
      assert.deepEqual([row?.status, row?.didNotRun], ["skip", true]);
      assert.equal(gateStatus(row!), "skip");
      assert.match(row!.detail, /could not read/);
    }
  });

  it("is a skip when undecided ones could pass the limit, a warning when they cannot matter", async () => {
    const unknown = { state: "unknown", mergeable: null };
    const open = await rowOf([...many(8), unknown]);
    assert.equal(open.row?.status, "skip");
    assert.match(open.row!.detail, /8 found finished.*1 not decided/);
    const over = await rowOf([...many(9), unknown]);
    assert.equal(over.row?.status, "warn");
    assert.match(over.row!.detail, /^at least 9 wait/);
    const capped = { state: "blocked", total: 101 };
    assert.equal((await rowOf(many(9, capped))).row?.status, "skip");
  });

  it("one pull request that cannot be read is undecided; the rest still count", async () => {
    const { read } = forge(many(10));
    const flaky = async (url: string) => {
      if (url.endsWith("/pulls/4")) throw new Error("timeout");
      return read(url);
    };
    const [row] = await readyPullRequests(BASE, 8, flaky, () => NOW);
    assert.equal(row?.status, "warn");
    assert.doesNotMatch(row!.detail, /#4 /);
  });

  it("reads at most the oldest 30, and says so", async () => {
    const all = await rowOf(many(45, { state: "blocked" }));
    assert.equal(all.calls.length, 2 + 30 * 3);
    assert.match(all.row!.detail, /^at least 30 wait .* and 10 more\. Only the oldest 30 open/);
    const red = await rowOf(many(45, { state: "unstable" }));
    assert.equal(red.row?.status, "skip");
    assert.match(red.row!.detail, /Only the oldest 30/);
  });

  it("starts no request once the time is up", async () => {
    let clock = NOW;
    const { read, calls } = forge(many(30));
    const slow = async (url: string) => {
      clock += 5_000;
      return read(url);
    };
    const [row] = await readyPullRequests(BASE, 8, slow, () => clock);
    assert.ok(calls.length < 15, `${calls.length} requests`);
    assert.equal(row?.status, "skip");
  });

  it("asks only for this repository's own pulls and commits", async () => {
    const { calls } = await rowOf(many(9, { state: "blocked" }));
    assert.ok(calls.every((c) => c === "" || /^\/(?:pulls|commits)[/?]/.test(c)));
    assert.equal(new Set(calls).size, calls.length);
  });
});
