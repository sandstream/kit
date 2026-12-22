import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  auditRemoteBranchProtection,
  auditRemoteMergeRule,
  checkForgeRows,
  MERGE_RULE_ROW,
  parseGitRemote,
  runBranchProtectionAudit,
} from "./branch-protection-audit.js";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { READY_PRS_ROW } from "./ready-pull-requests.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("branch protection audit", () => {
  it("parses supported git remotes without accepting arbitrary hosts", () => {
    assert.deepEqual(parseGitRemote("git@github.com:owner/repo.git"), {
      host: "github.com",
      path: "owner/repo",
    });
    assert.deepEqual(parseGitRemote("https://gitlab.com/group/sub/repo.git"), {
      host: "gitlab.com",
      path: "group/sub/repo",
    });
    assert.equal(parseGitRemote("https://example.com/owner/repo.git"), null);
  });

  it("reports missing token as unverified without calling the API", async () => {
    let called = false;
    const row = await auditRemoteBranchProtection(
      "git@github.com:owner/repo.git",
      null,
      async () => {
        called = true;
        throw new Error("unexpected call");
      },
    );
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(called, false);
  });

  it("reads GitHub default branch and its protection flag", async () => {
    const urls: string[] = [];
    const row = await auditRemoteBranchProtection(
      "git@github.com:owner/repo.git",
      "fake-token",
      async (url) => {
        urls.push(String(url));
        return new Response(
          JSON.stringify(urls.length === 1 ? { default_branch: "main" } : { protected: true }),
          { status: 200 },
        );
      },
    );
    assert.equal(row.status, "pass");
    assert.deepEqual(urls, [
      "https://api.github.com/repos/owner/repo",
      "https://api.github.com/repos/owner/repo/branches/main",
    ]);
  });

  it("reports an unprotected GitLab default branch", async () => {
    const row = await auditRemoteBranchProtection(
      "https://gitlab.com/group/repo.git",
      "fake-token",
      async (url) =>
        new Response(
          JSON.stringify(
            String(url).endsWith("/repository/branches/main")
              ? { protected: false }
              : { default_branch: "main" },
          ),
          { status: 200 },
        ),
    );
    assert.equal(row.status, "warn");
    assert.match(row.detail, /unprotected/);
  });
});

describe("branch protection failures and project config", () => {
  it("treats API errors and malformed responses as unverified", async () => {
    for (const response of [
      new Response("{}", { status: 403 }),
      new Response("{}", { status: 200 }),
    ]) {
      const row = await auditRemoteBranchProtection(
        "git@github.com:owner/repo.git",
        "fake-token",
        async () => response,
      );
      assert.equal(row.status, "warn");
      assert.equal(row.didNotRun, true);
    }
  });
  it("reads the declared kit secret and the git origin without exposing the token", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-branch-audit-"));
    const oldToken = process.env.GITHUB_TOKEN;
    const oldAirgap = process.env.KIT_AIRGAP;
    const oldFetch = globalThis.fetch;
    try {
      execFileSync("git", ["init", "-q", root]);
      execFileSync("git", ["-C", root, "remote", "add", "origin", "git@github.com:owner/repo.git"]);
      writeFileSync(join(root, ".kit.toml"), '[secrets.keys.GITHUB_TOKEN]\nsource = "env"\n');
      process.env.GITHUB_TOKEN = "private-test-token";
      let calls = 0;
      globalThis.fetch = async (_url, options) => {
        calls++;
        assert.equal(
          (options?.headers as Record<string, string>).Authorization,
          "Bearer private-test-token",
        );
        const url = String(_url);
        if (url.endsWith("/rules/branches/main"))
          return new Response(JSON.stringify([{ type: "pull_request", parameters: {} }]));
        if (url.endsWith("/required_pull_request_reviews"))
          return new Response("{}", { status: 403 });
        return new Response(
          JSON.stringify(
            url.endsWith("/repos/owner/repo") ? { default_branch: "main" } : { protected: true },
          ),
          { status: 200 },
        );
      };
      const rows = await runBranchProtectionAudit(root);
      assert.deepEqual(
        rows.map((r) => [r.name, r.status]),
        [
          ["default branch protection", "pass"],
          ["default branch required reviews", "warn"],
          ["default branch required check sources", "pass"],
          ["default branch merge queue or up-to-date rule", "warn"],
        ],
      );
      const before = calls;
      assert.doesNotMatch(JSON.stringify(rows), /private-test-token/);
      process.env.KIT_AIRGAP = "1";
      const [offline] = await runBranchProtectionAudit(root);
      assert.equal(offline.status, "skip");
      assert.equal(offline.didNotRun, true);
      assert.equal(calls, before);
    } finally {
      if (oldToken === undefined) delete process.env.GITHUB_TOKEN;
      else process.env.GITHUB_TOKEN = oldToken;
      if (oldAirgap === undefined) delete process.env.KIT_AIRGAP;
      else process.env.KIT_AIRGAP = oldAirgap;
      globalThis.fetch = oldFetch;
      rmTemp(root);
    }
  });
});

/** A stub GitHub: the repo, its branch rules and classic required checks, by URL suffix. */
function forge(rules: unknown, classic: { status: number; body?: unknown } = { status: 404 }) {
  const urls: string[] = [];
  const fetcher = async (input: string | URL | Request) => {
    const url = String(input);
    urls.push(url);
    if (url.endsWith("/repos/owner/repo"))
      return new Response(JSON.stringify({ default_branch: "main" }));
    if (url.endsWith("/rules/branches/main"))
      return rules === null
        ? new Response("{}", { status: 500 })
        : new Response(JSON.stringify(rules));
    if (url.endsWith("/branches/main/protection/required_status_checks"))
      return new Response(JSON.stringify(classic.body ?? {}), { status: classic.status });
    return new Response("{}", { status: 404 });
  };
  return { fetcher, urls };
}

const REMOTE = "git@github.com:owner/repo.git";
const checks = (strict: boolean) => ({
  type: "required_status_checks",
  parameters: {
    strict_required_status_checks_policy: strict,
    required_status_checks: [{ context: "build-and-test" }],
  },
});

describe("merge rule: a merge queue or up-to-date branches on the default branch", () => {
  it("warns when main requires neither, as sandstream/kit did on 2026-12-10", async () => {
    const gh = forge([{ type: "pull_request", parameters: {} }, checks(false)]);
    const row = await auditRemoteMergeRule(REMOTE, "t", gh.fetcher);
    assert.equal(row.name, MERGE_RULE_ROW);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, undefined);
    assert.match(
      row.detail,
      /main: requires neither a merge queue nor up-to-date branches; classic/,
    );
    assert.match(row.suggestion ?? "", /Require merge queue/);
    assert.ok(gh.urls.every((u) => u.startsWith("https://api.github.com/repos/owner/repo")));
  });

  it("passes on a ruleset merge queue, a strict ruleset, or strict classic protection", async () => {
    const queue = await auditRemoteMergeRule(REMOTE, "t", forge([{ type: "merge_queue" }]).fetcher);
    assert.equal(queue.status, "pass");
    assert.match(queue.detail, /requires a merge queue \(ruleset\)/);
    const strict = await auditRemoteMergeRule(REMOTE, "t", forge([checks(true)]).fetcher);
    assert.match(strict.detail, /up-to-date branches \(ruleset\)/);
    const classic = forge([], { status: 200, body: { strict: true, contexts: [] } });
    const fromClassic = await auditRemoteMergeRule(REMOTE, "t", classic.fetcher);
    assert.equal(fromClassic.status, "pass");
    assert.match(fromClassic.detail, /up-to-date branches \(classic protection\)/);
    const classicLoose = forge([], { status: 200, body: { strict: false } });
    const loose = await auditRemoteMergeRule(REMOTE, "t", classicLoose.fetcher);
    assert.equal(loose.status, "warn");
    assert.doesNotMatch(loose.detail, /classic protection not readable/);
  });

  it("never passes on missing data: no token, unreadable rules or a failed request", async () => {
    let called = false;
    const none = await auditRemoteMergeRule(REMOTE, null, async () => {
      called = true;
      throw new Error("unexpected call");
    });
    assert.deepEqual([none.status, none.didNotRun, called], ["warn", true, false]);
    assert.match(none.detail, /^could not read: no GITHUB_TOKEN in kit secrets/);
    const unread = await auditRemoteMergeRule(REMOTE, "t", forge(null).fetcher);
    assert.deepEqual([unread.status, unread.didNotRun], ["warn", true]);
    const thrown = await auditRemoteMergeRule(REMOTE, "t", async () => {
      throw new Error("offline");
    });
    assert.deepEqual([thrown.status, thrown.didNotRun], ["warn", true]);
    const gitlab = await auditRemoteMergeRule("https://gitlab.com/g/r.git", "t", forge([]).fetcher);
    assert.deepEqual([gitlab.status, gitlab.didNotRun], ["skip", true]);
  });

  it("only reads: every request is a GET", async () => {
    const methods: string[] = [];
    await auditRemoteMergeRule(REMOTE, "t", async (input, init) => {
      methods.push(init?.method ?? "GET");
      return forge([checks(false)]).fetcher(input);
    });
    assert.ok(methods.length >= 2);
    assert.ok(methods.every((m) => m === "GET"));
  });

  it("kit check: no row without a forge origin, 'could not read' without a token", async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-merge-rule-"));
    t.after(() => rmTemp(root));
    execFileSync("git", ["init", "-q", root]);
    assert.deepEqual(await checkForgeRows(root), []);
    execFileSync("git", ["-C", root, "remote", "add", "origin", REMOTE]);
    writeFileSync(join(root, ".kit.toml"), '[project]\nname = "x"\n');
    const rows = await checkForgeRows(root, async () => {
      throw new Error("no request without a token");
    });
    assert.equal(rows.length, 2);
    assert.deepEqual([rows[0]!.status, rows[0]!.didNotRun], ["warn", true]);
    assert.deepEqual([rows[1]!.name, rows[1]!.status], [READY_PRS_ROW, "skip"]);
    for (const row of rows)
      assert.match(row.detail, /could not read: no GITHUB_TOKEN in kit secrets/);
  });
});
