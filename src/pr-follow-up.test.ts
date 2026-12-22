import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { pathToFileURL } from "node:url";

const root = join(import.meta.dirname, "..", ".github");
const action = join(root, "actions", "pr-follow-up");
const repo = "team/project";
const bot = "github-actions[bot]";
const author = "maintainer";
const first = "a".repeat(40);
const base = "f".repeat(40);

function fixture() {
  const pr = {
    number: 12,
    state: "OPEN",
    isDraft: false,
    author: { login: author },
    authorAssociation: "OWNER",
    defaultBranch: "main",
    baseRefName: "main",
    baseRefOid: base,
    headRefOid: first,
    headRepository: { nameWithOwner: repo },
    headRefName: "claude/topic",
    labels: { nodes: [] as { name: string }[], pageInfo: { hasNextPage: false } },
    mergeable: "MERGEABLE",
    mergeStateStatus: "BLOCKED",
    commits: { nodes: [{ commit: { oid: first, statusCheckRollup: { state: "FAILURE" } } }] },
  };
  const comments: { id: number; body: string; created_at: string; user: { login: string } }[] = [];
  function post(body: string, login = bot) {
    const row = {
      id: comments.length + 1,
      body,
      created_at: new Date().toISOString(),
      user: { login },
    };
    comments.push(row);
    return row;
  }
  const api = {
    repo,
    pull: () => pr,
    comments: () => comments,
    finish: (id: number, body: string) => {
      comments[id - 1].body = body;
    },
    viewer: () => author,
    origin: () => repo,
    comment: (number: number, body: string) => {
      assert.equal(number, pr.number);
      return post(body, body.startsWith("<!-- kit-claim") ? author : bot);
    },
  };
  function push(char: string) {
    pr.headRefOid = char.repeat(40);
    pr.commits.nodes[0].commit.oid = pr.headRefOid;
  }
  return { api, pr, comments, post, push, status: pr.commits.nodes[0].commit.statusCheckRollup };
}

type Api = ReturnType<typeof fixture>["api"];
type Launch = (args: string[]) => void;
interface Follow {
  observe(api: Api, number: number, write: boolean): { next: string; agent?: string };
  work(api: Api, number: number, agent: string, launch: Launch, guard: () => boolean): boolean;
}

const { observe, work } = (await import(
  pathToFileURL(join(action, "follow-up.mjs")).href
)) as Follow;
const attempt = (
  api: Api,
  run: Launch = () => assert.fail("unexpected launch"),
  agent = "claude",
) => work(api, 12, agent, run, () => true);

it("uses only the trusted workflow for observation and bounds each run", () => {
  const yaml = readFileSync(join(root, "workflows", "pr-follow-up.yml"), "utf8");
  assert.match(yaml, /workflow_run:/);
  assert.match(yaml, /push:\s+branches: \[main\]/);
  assert.match(yaml, /7,22,37,52/);
  assert.ok(
    yaml.includes("github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"),
  );
  assert.match(yaml, /cancel-in-progress: false/);
  assert.match(yaml, /persist-credentials: false/);
  assert.doesNotMatch(yaml, /contents: write|pull_request_target|head_sha|secrets\./);
  const entry = readFileSync(join(action, "action.yml"), "utf8");
  assert.match(entry, /follow-up.mjs" observe/);
  assert.doesNotMatch(entry, / work /);
});

it("previews, issues one request, lets the author claim it, then reports green once", () => {
  const { api, pr, comments, push, status } = fixture();
  assert.equal(observe(api, 12, false).next, "request");
  assert.equal(comments.length, 0);
  observe(api, 12, true);
  observe(api, 12, true);
  assert.equal(comments.length, 1);
  assert.equal(
    attempt(api, (args) => {
      assert.equal(args[0], "ctx");
      assert.match(args.at(-1)!, /team\/project PR #12/);
      assert.ok(args.at(-1)!.includes(first));
      assert.ok(args.at(-1)!.includes(base));
      push("b");
    }),
    true,
  );
  assert.equal(attempt(api), false);
  status.state = "PENDING";
  assert.equal(observe(api, 12, true).next, "wait");
  status.state = "SUCCESS";
  pr.mergeStateStatus = "CLEAN";
  assert.equal(observe(api, 12, true).next, "ready");
  assert.equal(observe(api, 12, true).next, "wait");
  pr.baseRefOid = "c".repeat(40);
  pr.mergeable = "CONFLICTING";
  assert.equal(observe(api, 12, true).next, "request");
  assert.match(comments.at(-1)!.body, /repair 1 of 3/);
});

it("routes labelled handoffs before branch prefixes and handles conflicts without checks", () => {
  for (const agent of ["claude", "agy"]) {
    const { api, pr, status } = fixture();
    pr.labels.nodes.push({ name: `kit:${agent}` });
    pr.mergeable = "CONFLICTING";
    status.state = "PENDING";
    assert.equal(observe(api, 12, true).agent, agent);
    assert.equal(attempt(api, undefined, agent === "agy" ? "claude" : "agy"), false);
    assert.equal(
      attempt(
        api,
        (args) => {
          assert.equal(args[0], agent === "claude" ? "ctx" : "agy");
          assert.ok(args.some((arg) => arg.includes("(conflict)")));
          pr.mergeable = "MERGEABLE";
        },
        agent,
      ),
      true,
    );
  }
});

it("ignores forks, drafts, unknown merges, foreign authors, deleted heads and opt-outs", () => {
  for (const override of [
    { isDraft: true },
    { state: "CLOSED" },
    { state: "MERGED" },
    { authorAssociation: "NONE" },
    { mergeable: "UNKNOWN" },
    { headRepository: { nameWithOwner: "other/fork" } },
    { baseRefName: "other" },
    { headRefName: "main" },
    { headRepository: null },
    { labels: { nodes: [{ name: "kit:off" }], pageInfo: { hasNextPage: false } } },
  ]) {
    const { api, pr, comments } = fixture();
    Object.assign(pr, override);
    observe(api, 12, true);
    assert.equal(comments.length, 0);
  }
});

it("refuses a forged request, mismatched account, changed base or stale head", () => {
  const { api, comments, pr, push } = fixture();
  observe(api, 12, true);
  comments[0].user.login = author;
  assert.equal(attempt(api), false);
  comments[0].user.login = bot;
  assert.equal(attempt({ ...api, viewer: () => "outsider" }), false);
  assert.equal(attempt({ ...api, origin: () => "other/repo" }), false);
  pr.baseRefOid = "b".repeat(40);
  assert.equal(attempt(api), false);
  pr.baseRefOid = base;
  push("c");
  assert.equal(attempt(api), false);
  assert.equal(comments.length, 1);
});

it("stops a competing worker and a late claim on a closed pull request", () => {
  for (const close of [false, true]) {
    const { api, pr, post } = fixture();
    observe(api, 12, true);
    api.comment = (_number, body) => {
      if (close) pr.state = "CLOSED";
      else post(body, author);
      return post(body, author);
    };
    assert.equal(attempt(api), false);
  }
});

it("keeps the original claim valid across an overdue reminder", () => {
  const { api, comments, post } = fixture();
  observe(api, 12, true);
  comments[0].created_at = "2024-01-01T00:00:00Z";
  const comment = api.comment;
  api.comment = (number, body) => {
    post("<!-- kit-claim:v1 1 -->", author);
    return comment(number, body);
  };
  assert.equal(observe(api, 12, true).next, "overdue");
  assert.equal(attempt(api), false);
});

it("counts failed repairs across pushes and expired leases, then requires intervention", () => {
  const { api, comments, push } = fixture();
  for (const next of ["b", "c", "d"]) {
    assert.equal(observe(api, 12, true).next, "request");
    if (next === "c") {
      comments.push({
        user: { login: author },
        id: comments.length + 1,
        body: `<!-- kit-claim:v1 ${comments.length} -->`,
        created_at: "2024-01-01T00:00:00Z",
      });
    } else {
      assert.equal(
        attempt(api, () => push(next)),
        true,
      );
    }
  }
  assert.equal(observe(api, 12, true).next, "blocked");
  assert.equal(observe(api, 12, true).next, "wait");
  assert.equal(attempt(api), false);
  push("e");
  assert.equal(observe(api, 12, true).next, "request");
  assert.match(comments.at(-1)!.body, /repair 1 of 3/);
});

it("counts a clean CLI exit that left CI red and never posts agent output", () => {
  const { api, comments } = fixture();
  observe(api, 12, true);
  assert.throws(() => attempt(api, () => {}), /same failure/);
  observe(api, 12, true);
  assert.match(comments.at(-1)!.body, /repair 2 of 3/);
  assert.throws(() =>
    attempt(api, () => {
      throw new Error("private diagnostic");
    }),
  );
  assert.doesNotMatch(comments.at(-1)!.body, /private diagnostic/);
});

it("takes an explicit assignment on an otherwise unknown branch and honors a later label", () => {
  const { api, pr } = fixture();
  pr.headRefName = "fix/bug";
  assert.equal(observe(api, 12, true).next, "unassigned");
  Object.assign(pr, { body: "<!-- kit-agent: agy -->" });
  assert.equal(observe(api, 12, true).agent, "agy");
  pr.labels.nodes.push({ name: "kit:claude" });
  assert.equal(observe(api, 12, true).agent, "claude");
});

it("queues no repair for checks that fail on the default branch too, and fails closed", () => {
  const { api, pr, comments } = fixture();
  const rollup = (nodes: object[], hasNextPage = false) => ({
    contexts: { nodes, pageInfo: { hasNextPage } },
  });
  const supply = { name: "Supply-chain (bumblebee)", conclusion: "FAILURE" };
  const gate = { name: "Security gate", conclusion: "FAILURE" };
  const tests = { name: "build-and-test", conclusion: "FAILURE" };
  const head = pr.commits.nodes[0].commit.statusCheckRollup as Record<string, unknown>;
  const cases: [object, object | null, string][] = [
    [rollup([supply, gate]), rollup([supply, gate, tests]), "wait"],
    [rollup([supply, tests]), rollup([supply, gate]), "request"],
    [rollup([supply]), rollup([supply], true), "request"],
    [rollup([supply], true), rollup([supply]), "request"],
    [rollup([supply]), null, "request"],
    [
      rollup([{ context: "legacy", state: "ERROR" }]),
      rollup([{ context: "legacy", state: "ERROR" }]),
      "wait",
    ],
  ];
  for (const [mine, main, next] of cases) {
    Object.assign(head, mine);
    Object.assign(pr, { baseRollup: main });
    assert.equal(observe(api, 12, false).next, next, JSON.stringify({ mine, main }));
  }
  assert.equal(comments.length, 0);
});
