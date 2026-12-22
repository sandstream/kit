import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkForgeRows, runBranchProtectionAudit } from "./branch-protection-audit.js";
import { gateStatus } from "./security-types.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { execPinned } from "./vendor-cli-pin.js";

const repo = "team/sample";
const base = "repos/" + repo;
const rules = base + "/rules/branches/release%2Fstable";
const branch = base + "/branches/release%2Fstable";
const config = '[project]\nname = "sample"\n';

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-gh-branch-"));
  const old = { ...process.env };
  t.after(() => {
    for (const key of [
      "KIT_GITHUB_CLI_REPO",
      "KIT_AIRGAP",
      "GH_TOKEN",
      "GITHUB_TOKEN",
      "GH_DEBUG",
    ]) {
      if (old[key] === undefined) delete process.env[key];
      else process.env[key] = old[key];
    }
    rmTemp(root);
  });
  execFileSync("git", ["init", "-q", root]);
  execFileSync("git", ["-C", root, "remote", "add", "origin", "git@github.com:team/sample.git"]);
  writeFileSync(join(root, ".kit.toml"), config);
  process.env.KIT_GITHUB_CLI_REPO = repo;
  delete process.env.KIT_AIRGAP;
  return root;
}

const pulls = base + "/pulls?state=open&sort=created&direction=asc&per_page=30";

function reply(path: string): unknown {
  if (path === "user") return { login: "reader" };
  if (path === base) return { full_name: "Team/Sample", default_branch: "release/stable" };
  if (path === branch) return { protected: true };
  if (path === rules)
    return [
      {
        type: "required_status_checks",
        parameters: {
          strict_required_status_checks_policy: true,
          required_status_checks: [{ context: "build", integration_id: 7 }],
        },
      },
    ];
  if (path.endsWith("/required_pull_request_reviews"))
    return { required_approving_review_count: 2 };
  throw new Error("unavailable");
}

function fakeGh(response: (path: string) => unknown = reply) {
  const calls: Parameters<typeof execPinned>[] = [];
  const run: typeof execPinned = async (...call) => {
    calls.push(call);
    const value = response(call[1].at(-1)!);
    return { stdout: typeof value === "string" ? value : JSON.stringify(value), stderr: "" };
  };
  return { calls, run };
}

it("uses the stored gh login, GET and the origin on github.com for both commands", async (t) => {
  const root = fixture(t);
  process.env.GH_TOKEN = "ambient";
  process.env.GITHUB_TOKEN = "ambient";
  process.env.GH_DEBUG = "api";
  const gh = fakeGh();
  const [row] = await checkForgeRows(root, undefined, gh.run);
  assert.equal(row.status, "pass");
  // The pull request row reads at the same time, over the same login (one `user` request).
  assert.deepEqual(
    gh.calls.map((c) => c[1].at(-1)).sort(),
    [base, branch + "/protection/required_status_checks", pulls, rules, "user"].sort(),
  );
  gh.calls.length = 0;
  const rows = await runBranchProtectionAudit(root, gh.run);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].status, "pass");
  assert.equal(rows[3].status, "pass");
  const paths = gh.calls.map((c) => c[1].at(-1));
  assert.equal(new Set(paths).size, paths.length);
  assert.ok(paths.includes(branch));
  for (const [tool, args, options] of gh.calls) {
    assert.equal(tool, "gh");
    assert.deepEqual(args.slice(0, 5), ["api", "--hostname", "github.com", "--method", "GET"]);
    assert.equal(options?.cwd, root);
    assert.equal(options?.timeout, 10_000);
    assert.equal(options?.maxBuffer, 1_000_000);
    assert.equal(options?.env?.GH_PROMPT_DISABLED, "1");
    assert.equal(options?.env?.GH_DEBUG, undefined);
    assert.equal(options?.env?.GH_TOKEN, undefined);
    assert.equal(options?.env?.GITHUB_TOKEN, undefined);
    assert.doesNotMatch(JSON.stringify(args), /ambient|Authorization|auth token/);
  }
});

it("fails closed on missing login, an unexpected identity, redirects and unreadable rules", async (t) => {
  const root = fixture(t);
  writeFileSync(join(root, ".kit.toml"), config + '[context.github]\nuser = "reader"\n');
  for (const [bad, value] of [
    ["user", {}],
    ["user", { login: "other" }],
    [base, { full_name: "team/another", default_branch: "main" }],
    [base, { full_name: repo, default_branch: ".." }],
    [rules, null],
    [rules, "{}"],
    [rules, "bad JSON"],
    [rules, "[null]"],
    [rules, [{ type: "required_status_checks" }]],
    [
      rules,
      [
        {
          type: "required_status_checks",
          parameters: { strict_required_status_checks_policy: "true" },
        },
      ],
    ],
    [
      rules,
      [
        {
          type: "required_status_checks",
          parameters: {
            strict_required_status_checks_policy: true,
            required_status_checks: [{}],
          },
        },
      ],
    ],
    [rules, "[" + " ".repeat(1_000_000) + "]"],
  ] as const) {
    const gh = fakeGh((path) => (path === bad ? value : reply(path)));
    const [row] = await checkForgeRows(root, undefined, gh.run);
    assert.equal(gateStatus(row), "fail");
    assert.equal(row.didNotRun, true);
    const asked = gh.calls.map((c) => c[1].at(-1)).filter((path) => path !== pulls);
    assert.equal(asked.at(-1), bad);
  }
  const error = fakeGh(() => {
    throw new Error("private diagnostic");
  });
  const [row] = await checkForgeRows(root, undefined, error.run);
  assert.equal(gateStatus(row), "fail");
  assert.doesNotMatch(JSON.stringify(row), /private diagnostic/);
});

it("requires a matching opt-in and never replaces an explicit credential or air gap", async (t) => {
  const root = fixture(t);
  const gh = fakeGh();
  for (const selected of ["", "other/sample", "*", "team/sample/other"]) {
    process.env.KIT_GITHUB_CLI_REPO = selected;
    assert.equal((await checkForgeRows(root, undefined, gh.run))[0].didNotRun, true);
  }
  process.env.KIT_GITHUB_CLI_REPO = repo;
  process.env.KIT_AIRGAP = "1";
  assert.equal((await checkForgeRows(root, undefined, gh.run))[0].status, "skip");
  delete process.env.KIT_AIRGAP;
  for (const setting of ['org = "other"', 'remote = "github.com/team/other"']) {
    writeFileSync(join(root, ".kit.toml"), config + "[context.github]\n" + setting + "\n");
    assert.equal((await checkForgeRows(root, undefined, gh.run))[0].didNotRun, true);
  }
  writeFileSync(join(root, ".kit.toml"), config + '[secrets.keys.GITHUB_TOKEN]\nsource = "env"\n');
  delete process.env.GITHUB_TOKEN;
  assert.equal((await checkForgeRows(root, undefined, gh.run))[0].didNotRun, true);
  process.env.GITHUB_TOKEN = "declared";
  let reads = 0;
  const denied = await checkForgeRows(
    root,
    async () => {
      reads++;
      return new Response("denied", { status: 403 });
    },
    gh.run,
  );
  assert.deepEqual(
    denied.map((r) => r.didNotRun),
    [true, true],
  );
  assert.equal(reads, 2);
  assert.equal(gh.calls.length, 0);
});

it("never invokes gh for GitLab or an unsupported host", async (t) => {
  const gh = fakeGh();
  const root = fixture(t);
  for (const host of ["gitlab.com", "example.invalid"]) {
    execFileSync("git", ["-C", root, "remote", "set-url", "origin", `https://${host}/${repo}.git`]);
    await runBranchProtectionAudit(root, gh.run);
    await checkForgeRows(root, undefined, gh.run);
  }
  assert.equal(gh.calls.length, 0);
});

it("reads max_ready_prs from [governance.agent] for the pull request row", async (t) => {
  const root = fixture(t);
  writeFileSync(join(root, ".kit.toml"), `${config}[governance.agent]\nmax_ready_prs = 1\n`);
  const gh = fakeGh((path) => {
    if (path === pulls) return [1, 2].map((number) => ({ number, created_at: "2026-12-20" }));
    if (/pulls\/\d$/.test(path)) return { mergeable: true, mergeable_state: "clean" };
    return reply(path);
  });
  const row = (await checkForgeRows(root, undefined, gh.run))[1];
  assert.equal(row?.status, "warn");
  assert.match(row!.detail, /^2 wait for a person, and the limit is 1/);
});
