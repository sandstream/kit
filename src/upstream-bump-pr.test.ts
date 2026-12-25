/**
 * scripts/upstream-bump-pr.mjs opens or updates the ONE scanner-bump pull request as a GitHub App.
 * Offline: the REST calls go to a recorded fake, and the workflow is read as text. What must hold:
 * the branch is rebuilt on the commit the bumps were applied to, an open pull request is updated
 * rather than duplicated, nothing is merged, and the App's key reaches one workflow step only.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

type Api = (method: string, path: string, body?: unknown) => Promise<unknown>;
type Args = { repo: string; baseSha: string; title: string; body: string; files: unknown[] };
interface PrScript {
  UPSTREAM_BUMP: { permissions: Record<string, string> };
  manifestFiles(manifest: unknown): string[];
  client(token: string, fetchImpl: typeof fetch): Api;
  publish(api: Api, args: Args): Promise<{ action: string; number?: number }>;
}
interface TokenScript {
  tokenRequest(repository: string, permissions?: object): object;
  installationToken(env: Record<string, string | undefined>, app?: unknown): Promise<string>;
}

const script = (name: string) => import(pathToFileURL(join(REPO_ROOT, "scripts", name)).href);
const load = async () => (await script("upstream-bump-pr.mjs")) as PrScript;
const loadToken = async () => (await script("github-app-token.mjs")) as TokenScript;

const BASE = "a".repeat(40);
const REPO = "sandstream/kit";

/** A fake GitHub: answers by `METHOD path`, records every call. */
function fakeApi(answers: Record<string, unknown>) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const api: Api = (method, path, body) => {
    calls.push({ method, path, body });
    const key = `${method} ${path}`;
    return Promise.resolve(key in answers ? answers[key] : {});
  };
  return { api, calls, said: () => calls.map((c) => `${c.method} ${c.path}`) };
}

const PULLS = `GET /repos/${REPO}/pulls?state=open&base=main&head=sandstream%3Aupstream%2Fscanner-bumps`;
const common = {
  [`GET /repos/${REPO}/git/commits/${BASE}`]: { tree: { sha: "basetree" } },
  [`POST /repos/${REPO}/git/trees`]: { sha: "newtree" },
  [`POST /repos/${REPO}/git/commits`]: { sha: "c".repeat(40) },
};
const files = [{ path: "mise.toml", content: "x" }];
/** An open pull request whose branch head holds `tree` on BASE. */
const existing = (number: number, tree: string) => ({
  ...common,
  [PULLS]: [{ number }],
  [`GET /repos/${REPO}/git/ref/heads/upstream/scanner-bumps`]: { object: { sha: "old" } },
  [`GET /repos/${REPO}/git/commits/old`]: { tree: { sha: tree }, parents: [{ sha: BASE }] },
});
const args = { repo: REPO, baseSha: BASE, files, title: "t", body: "b" };

describe("upstream-bump-pr publish", () => {
  it("creates the branch on the base commit and opens one pull request", async () => {
    const { publish } = await load();
    const fake = fakeApi({
      ...common,
      [PULLS]: [],
      [`GET /repos/${REPO}/git/ref/heads/upstream/scanner-bumps`]: null,
      [`POST /repos/${REPO}/pulls`]: { number: 7 },
    });
    assert.deepEqual(await publish(fake.api, args), { action: "opened", number: 7 });
    const tree = fake.calls.find((c) => c.path.endsWith("/git/trees"))?.body;
    assert.deepEqual(tree, {
      base_tree: "basetree",
      tree: [{ path: "mise.toml", mode: "100644", type: "blob", content: "x" }],
    });
    const commit = fake.calls.find((c) => c.method === "POST" && c.path.endsWith("/git/commits"));
    assert.deepEqual(commit?.body, { message: "t\n\nb", tree: "newtree", parents: [BASE] });
    const ref = fake.calls.find((c) => c.path.endsWith("/git/refs"))?.body;
    assert.deepEqual(ref, { ref: "refs/heads/upstream/scanner-bumps", sha: "c".repeat(40) });
    const pr = fake.calls.find((c) => c.method === "POST" && c.path.endsWith("/pulls"))?.body;
    assert.deepEqual(pr, { title: "t", head: "upstream/scanner-bumps", base: "main", body: "b" });
    assert.ok(!fake.said().some((s) => /merge/.test(s)), "nothing merges");
  });

  it("rebuilds the branch and updates the open pull request instead of opening another", async () => {
    const { publish } = await load();
    const fake = fakeApi(existing(9, "oldtree"));
    assert.deepEqual(await publish(fake.api, args), { action: "updated", number: 9 });
    const moved = fake.calls.find((c) => c.method === "PATCH" && c.path.includes("/git/refs/"));
    assert.deepEqual(moved?.body, { sha: "c".repeat(40), force: true });
    assert.ok(fake.said().includes(`PATCH /repos/${REPO}/pulls/9`));
    assert.ok(!fake.said().includes(`POST /repos/${REPO}/pulls`));
  });

  it("does not push when the branch already holds the same tree on the same base", async () => {
    const { publish } = await load();
    const fake = fakeApi(existing(9, "newtree"));
    assert.deepEqual(await publish(fake.api, args), { action: "unchanged", number: 9 });
    assert.ok(!fake.said().includes(`POST /repos/${REPO}/git/commits`));
  });
});

describe("upstream-bump-pr with nothing to bump, and its inputs", () => {
  it("closes an open pull request when main has caught up, and does nothing otherwise", async () => {
    const { publish } = await load();
    const open = fakeApi({ [PULLS]: [{ number: 9 }] });
    assert.deepEqual(await publish(open.api, { ...args, files: [] }), {
      action: "closed",
      number: 9,
    });
    const closed = open.calls.find((c) => c.method === "PATCH");
    assert.deepEqual(closed?.body, { state: "closed" });
    const none = fakeApi({ [PULLS]: [] });
    assert.deepEqual(await publish(none.api, { ...args, files: [] }), { action: "none" });
    assert.equal(none.calls.length, 1);
  });

  it("refuses a manifest path that leaves the repository", async () => {
    const { manifestFiles } = await load();
    assert.deepEqual(manifestFiles({ files: [".kit.toml", ".github/workflows/security.yml"] }), [
      ".kit.toml",
      ".github/workflows/security.yml",
    ]);
    for (const bad of ["../x", "/etc/passwd", "a/../b", "a//b", "a/./b", "C:\\x", 3]) {
      assert.throws(() => manifestFiles({ files: [bad] }), /refusing manifest path/, String(bad));
    }
    assert.deepEqual(manifestFiles({}), []);
  });
});

describe("upstream-bump-pr client and token", () => {
  it("sends the token, follows no redirect, reads a missing GET as null and throws on failure", async () => {
    const { client } = await load();
    const seen: RequestInit[] = [];
    const reply = (status: number) =>
      ((_url: string, init: RequestInit) => {
        seen.push(init);
        return Promise.resolve(new Response(JSON.stringify({ ok: 1 }), { status }));
      }) as unknown as typeof fetch;
    assert.equal(await client("tok", reply(404))("GET", "/x"), null);
    assert.deepEqual(await client("tok", reply(201))("POST", "/x", { a: 1 }), { ok: 1 });
    await assert.rejects(client("tok", reply(422))("POST", "/x", {}), /POST \/x: HTTP 422/);
    const headers = seen[0].headers as Record<string, string>;
    assert.equal(headers.Authorization, "Bearer tok");
    assert.equal(seen[0].redirect, "error");
  });

  it("asks for this repository and contents, pull requests and workflows write only", async () => {
    const { UPSTREAM_BUMP } = await load();
    const { tokenRequest, installationToken } = await loadToken();
    assert.deepEqual(tokenRequest("sandstream/kit", UPSTREAM_BUMP.permissions), {
      repositories: ["kit"],
      permissions: { contents: "write", pull_requests: "write", workflows: "write" },
    });
    await assert.rejects(
      installationToken({ GITHUB_REPOSITORY: "o/r", UPSTREAM_BUMP_APP_ID: "1" }, UPSTREAM_BUMP),
      /UPSTREAM_BUMP_APP_ID and UPSTREAM_BUMP_APP_PRIVATE_KEY are required/,
    );
  });
});

describe("upstream-watch.yml", () => {
  const text = readFileSync(join(REPO_ROOT, ".github", "workflows", "upstream-watch.yml"), "utf8");
  const steps = text.split(/\n {6}- /);

  it("keeps GITHUB_TOKEN read-only for code and gives the App key to one step", () => {
    assert.match(text, /\npermissions:\n {2}contents: read\n {2}issues: write\n\n/);
    assert.match(text, /persist-credentials: false/);
    const withKey = steps.filter((s) => /UPSTREAM_BUMP_APP_PRIVATE_KEY: \$\{\{ secrets\./.test(s));
    assert.equal(withKey.length, 1);
    assert.doesNotMatch(text.replace(withKey[0], ""), /UPSTREAM_BUMP_APP_PRIVATE_KEY: /);
    assert.match(withKey[0], /node scripts\/upstream-bump-pr\.mjs upstream-bumps\.json/);
    assert.doesNotMatch(withKey[0], /GITHUB_TOKEN|GH_TOKEN/);
    assert.doesNotMatch(text, /auto-merge|pr merge|--admin/);
  });

  it("updates the issue before it applies bumps, and fails visibly without the App", () => {
    const issue = text.indexOf("Open, update or close the upstream-drift issue");
    const apply = text.indexOf("--apply=upstream-bumps.json");
    assert.ok(issue > 0 && apply > issue, "the issue step runs first");
    const missing = steps.find((s) => s.includes("needs the App"));
    assert.match(missing ?? "", /if: .*env\.HAS_BUMP_APP != 'true'/);
    assert.match(missing ?? "", /::error title=Scanner bumps not proposed::/);
    assert.match(missing ?? "", /exit 1/);
  });

  it("on the daily run touches the issue only for an advisory and the bumps only for a waived fix", () => {
    const daily = /- cron: "(23 5 \* \* 0,2-6)"/.exec(text)?.[1];
    assert.ok(daily && text.includes(`DAILY: \${{ github.event.schedule == '${daily}' }}`));
    const gate = (name: string) =>
      /\n {8}if: (.*)/.exec(steps.find((s) => s.startsWith(`name: ${name}`)) ?? "")?.[1] ?? "";
    const only = (output: string) => `env.DAILY != 'true' || steps.watch.outputs.${output} != '0'`;
    assert.equal(gate("Open, update or close the upstream-drift issue"), only("advisories"));
    assert.equal(gate("Apply cooled scanner bumps"), only("urgent"));
    // Without the bump step there is no manifest, so neither step after it may run.
    for (const after of ["Open, update or close the scanner-bump", "Say that the scanner-bump"])
      assert.match(gate(after), /^steps\.bump\.outcome == 'success' && /);
  });
});
