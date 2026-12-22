/**
 * A Codex repair from the claim to the push, with real git repositories and a stand-in for `codex`.
 * No agent and no real sandbox runs here: the stand-in answers kit's probe as a working sandbox
 * would (`shut`) or runs everything in the open (`open`).
 */
import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { harnessPaths, projectRel } from "./utils/harness-paths.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ACTION = join(import.meta.dirname, "..", ".github", "actions", "pr-follow-up");
const load = (name: string) => import(pathToFileURL(join(ACTION, name)).href);
interface Desk {
  env: Record<string, string>;
}
interface Task {
  task: { reason: string; head: string; base: string };
  branch: string;
  prompt: string;
  stillOurs: () => boolean;
}
const codex = (await load("codex.mjs")) as {
  openDesk(checkout: string, env: NodeJS.ProcessEnv): Promise<Desk>;
  repair(desk: Desk, task: Task): string;
  asData(text: string): string;
  handedOver(path: string): boolean;
};
const { linkLeaves } = (await load("tree.mjs")) as { linkLeaves(p: string, to: string): boolean };
const { sandboxProblem } = (await load("sandbox.mjs")) as {
  sandboxProblem(tree: string, beside: string, tmp: string, env: NodeJS.ProcessEnv): string | null;
};
const { workCodex } = (await load("follow-up.mjs")) as {
  workCodex(api: unknown, n: number, tools: unknown, guard: () => void): Promise<boolean>;
};
const skip = process.platform === "win32" && "a Codex repair is refused on Windows";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@e.example", ...args], {
    encoding: "utf8",
    env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_COUNT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
function put(root: string, files: Record<string, string>) {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
}

const STAND_IN = `#!${process.execPath}
const { spawnSync } = require("child_process"), fs = require("fs"), home = process.env.HOME;
const args = process.argv.slice(2), command = args.slice(args.indexOf("--") + 1);
fs.appendFileSync(home + "/calls", JSON.stringify([args, process.env]) + "\\n");
if (args[0] === "exec") return void require(home + "/edit.cjs");
const probe = command.includes("--inside") && !fs.existsSync(home + "/open");
if (probe && fs.existsSync(home + "/socket")) {
  const reach = "require('net').connect(process.argv[1]).on('connect',()=>process.exit())";
  spawnSync(process.execPath, ["-e", reach, command[command.indexOf("--inside") + 2]]);
}
if (probe) return fs.writeFileSync(".kit-sandbox-probe", "x");
process.exit(spawnSync(command[0], command.slice(1), { stdio: "inherit" }).status ?? 1);
`;

/** A bare remote with `main` and a branch, the worker's folders, and what Codex will do. */
async function repairOf(t: TestContext, edit: string, files: Record<string, string> = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "kit-codex-")));
  t.after(() => rmTemp(home));
  const [remote, seed, checkout, work, bin] = ["remote", "seed", "checkout", "work", "bin"].map(
    (name) => join(home, name),
  ) as [string, string, string, string, string];
  const scripts = { build: "true", "format:check": "true", lint: "node lint.cjs" };
  put(seed, {
    "package.json": JSON.stringify({ scripts }),
    "lint.cjs": "",
    "a.txt": "main\n",
    ...files,
  });
  git(home, "init", "-q", "--bare", "-b", "main", remote);
  git(home, "init", "-q", "-b", "main", seed);
  git(seed, "remote", "add", "origin", remote);
  const save = (message: string, branch: string) => {
    git(seed, "add", "-A");
    git(seed, "commit", "-q", "--allow-empty", "-m", message);
    git(seed, "push", "-q", "origin", `HEAD:${branch}`);
    return git(seed, "rev-parse", "HEAD");
  };
  const first = save("first", "main");
  put(seed, { "a.txt": "branch\n" });
  const head = save("branch", "topic");
  git(seed, "checkout", "-q", first);
  put(seed, { "a.txt": "newer main\n" });
  const base = save("newer", "main");
  for (const dir of [checkout, work]) git(home, "clone", "-q", remote, dir);
  git(work, "config", "user.name", "Owner");
  git(work, "config", "user.email", "owner@e.example");
  put(work, { ".git/hooks/pre-push": "#!/bin/sh\nexit 1\n" });
  execFileSync("chmod", ["+x", join(work, ".git/hooks/pre-push")]);
  put(home, { "bin/codex": STAND_IN, "edit.cjs": edit, "worker.json": "{}" });
  execFileSync("chmod", ["+x", join(bin, "codex")]);
  const env = {
    ...process.env,
    HOME: home,
    GH_TOKEN: "in-the-environment",
    PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
    KIT_PR_WORKER_CLI: join(import.meta.dirname, "cli.js"),
  };
  const at = (branch = "topic") => git(remote, "rev-parse", branch);
  const open = () => codex.openDesk(checkout, env);
  const run = async (reason = "ci", stillOurs = () => true) =>
    codex.repair(await open(), {
      task: { reason, head, base },
      branch: "topic",
      prompt: "p",
      stillOurs,
    });
  const refused = async (why: RegExp, reason?: string, stillOurs?: () => boolean) => {
    await assert.rejects(run(reason, stillOurs), why);
    assert.equal(at(), head, "nothing was pushed");
  };
  return { home, path: env.PATH, seed, remote, head, base, at, open, run, refused, save };
}
const write = (path: string, text = "x\n") =>
  `require("fs").writeFileSync(${JSON.stringify(path)}, ${JSON.stringify(text)});`;

it("commits and pushes what Codex wrote, one commit on the claimed head", { skip }, async (t) => {
  const r = await repairOf(t, write("a.txt", "fixed\n") + write(".git/HEAD.lock", ""));
  const text = await r.run();
  const sha = r.at();
  assert.deepEqual(git(r.remote, "log", "-1", "--format=%P|%an|%B", sha).split("|"), [
    r.head,
    "Owner",
    "fix: repair the failing checks\n\nCo-Authored-By: Codex <noreply@openai.com>",
  ]);
  assert.equal(git(r.remote, "show", `${sha}:a.txt`), "fixed");
  assert.equal(r.at("main"), r.base);
  assert.match(
    text,
    /kit's script pushed .*secret scan, ADR check, build, format, lint\. Not run here/,
  );
  const calls = readFileSync(join(r.home, "calls"), "utf8").trim().split("\n");
  for (const [args, env] of calls.map((line) => JSON.parse(line) as [string[], object])) {
    assert.ok(args.includes("sandbox_workspace_write.network_access=false"));
    assert.equal("GH_TOKEN" in env, false);
  }
});

it("refuses what a person must decide, before any check runs", { skip }, async (t) => {
  const link = `require("fs").symlinkSync("../../home", "out");`;
  const nested = `require("child_process").execSync("git init -q sub && cd sub && git -c user.name=t -c user.email=t@e commit -q --allow-empty -m x");`;
  const r = await repairOf(t, "");
  for (const [edit, why] of [
    [
      `fs.mkdirSync(".github/workflows",{recursive:true});${write(".github/workflows/x.yml")}`,
      /x\.yml/,
    ],
    [write("package.json", "{}"), /protected or widely used file: `package\.json`/],
    [write(".GitAttributes"), /protected/],
    [`fs.mkdirSync("src");${write("src/config.ts")}`, /src\/config\.ts/],
    [link, /out \(link out of the tree\)/],
    [nested, /sub \(submodule\)/],
  ] as [string, RegExp][]) {
    writeFileSync(join(r.home, "edit.cjs"), `const fs=require("fs");${edit}`);
    await r.refused(why);
  }
});

it(
  "pushes nothing when a check fails or changes a file, or the pull request moved",
  { skip },
  async (t) => {
    const fix = write("a.txt", "fixed\n");
    const failing = await repairOf(t, fix, { "lint.cjs": 'console.log("@you");process.exit(1)' });
    await failing.refused(/the check "lint" failed; its output is in the worker log$/);
    const changing = await repairOf(t, fix, { "lint.cjs": write("a.txt", "planted\n") });
    await changing.refused(/the checks changed the files they checked/);
    const r = await repairOf(t, fix);
    await r.refused(/the pull request changed during the repair/, "ci", () => false);
    const token = ["gh", "p_", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"].join("");
    writeFileSync(join(r.home, "edit.cjs"), write("a.txt", `key ${token}\n`));
    await r.refused(/secret scan/);
    writeFileSync(join(r.home, "edit.cjs"), "");
    await r.refused(/changed nothing/);
    git(r.seed, "checkout", "-q", r.head);
    writeFileSync(join(r.home, "edit.cjs"), fix);
    const moved = await r
      .run("ci", () => Boolean(r.save("someone else", "topic")))
      .catch((error: Error) => error.message);
    assert.match(moved, /the branch moved while the repair ran/);
    assert.equal(git(r.remote, "log", "-1", "--format=%s", "topic"), "someone else");
  },
);

it(
  "merges the default branch, and refuses a conflict that is still marked",
  { skip },
  async (t) => {
    const r = await repairOf(t, write("b.txt"));
    await r.refused(/conflict markers are left in `a\.txt`/, "conflict");
    writeFileSync(join(r.home, "edit.cjs"), write("a.txt", "both\n"));
    await r.run("conflict");
    assert.equal(git(r.remote, "log", "-1", "--format=%P", "topic"), `${r.head} ${r.base}`);
    assert.equal(git(r.remote, "show", "topic:a.txt"), "both");
  },
);

it(
  "claims nothing when the sandbox does not hold; a handover names the owner",
  { skip },
  async (t) => {
    const r = await repairOf(t, write("package.json", "{}"));
    const comments = [
      { id: 1, body: `<!-- kit-follow:v1 request codex ci ${r.head} ${r.base} 0 -->`, user: "bot" },
    ].map((c) => ({
      ...c,
      created_at: "2026-12-22T00:00:00Z",
      user: { login: "github-actions[bot]" },
    }));
    const rollup = { state: "FAILURE" };
    const pr = {
      state: "OPEN",
      author: { login: "maintainer" },
      authorAssociation: "OWNER",
      defaultBranch: "main",
      baseRefName: "main",
      baseRefOid: r.base,
      headRefOid: r.head,
      headRefName: "topic",
      headRepository: { nameWithOwner: "team/sample" },
      labels: { nodes: [{ name: "kit:codex" }], pageInfo: { hasNextPage: false } },
      mergeable: "MERGEABLE",
      commits: { nodes: [{ commit: { oid: r.head, statusCheckRollup: rollup } }] },
    };
    const api = {
      repo: "team/sample",
      pull: () => pr,
      comments: () => comments,
      viewer: () => "maintainer",
      origin: () => "team/sample",
      comment: (_n: number, body: string) => {
        const row = {
          id: 2,
          body,
          created_at: new Date().toISOString(),
          user: { login: "maintainer" },
        };
        comments.push(row);
        return row;
      },
      finish: (_id: number, body: string) => (comments[1]!.body = body),
    };
    const work = () => workCodex(api, 12, { open: r.open, repair: codex.repair }, () => {});
    writeFileSync(join(r.home, "open"), "");
    await assert.rejects(work(), /reached (?:a file outside the branch|the branch's \.git)/);
    assert.equal(comments.length, 1);
    rmSync(join(r.home, "open"));
    rmSync(join(r.home, "worker.json"));
    await assert.rejects(work(), /not a folder that `kit pr-worker install codex` made/);
    assert.equal(comments.length, 1);
    put(r.home, { "worker.json": "{}" });
    await assert.rejects(work(), /package\.json/);
    assert.match(
      comments[1]!.body,
      /^<!-- kit-claim:v1 1 -->[^]*Nothing was pushed\. .*@maintainer, a person must finish this one\.\n<!-- kit-attempt-ended -->$/,
    );
  },
);

it("hands over every file that starts code, steers an agent or changes an install", () => {
  const table = harnessPaths({ base: "project" }).map((h) => projectRel(h));
  assert.ok(table.length > 20);
  const more = `.mcp.json .vscode/tasks.json .vscode/settings.json .devcontainer/devcontainer.json
    .opencode/plugin/x.js opencode.json .clinerules/x .windsurfrules AGENTS.md CLAUDE.md GEMINI.md
    CLAUDE.local.md mise.toml .mise.toml mise.local.toml .config/mise/config.toml .mise/config.toml
    .tool-versions .nvmrc .node-version .envrc package.json npm-shrinkwrap.json package-lock.json
    pnpm-lock.yaml pnpm-workspace.yaml yarn.lock bun.lockb .yarnrc.yml .npmrc action.yml lefthook.yml
    .husky/pre-push .gitattributes .gitmodules .github/workflows/x.yml .claude/hooks/x.sh`;
  for (const path of [...table, ...more.split(/\s+/)])
    for (const spelled of [path, `packages/a/${path}`, path.toUpperCase()])
      assert.equal(codex.handedOver(spelled), true, spelled);
  for (const path of ["src/foo.ts", "docs/AGENTS_GUIDE.md", "src/mise.ts", "a/b.test.ts", "x.json"])
    assert.equal(codex.handedOver(path), false, path);
});

it("refuses a sandbox that lets a command reach a socket file", { skip }, async (t) => {
  const r = await repairOf(t, "");
  const [tree, tmp] = [join(r.home, "work"), join(r.home, "tmp")];
  mkdirSync(tmp);
  writeFileSync(join(r.home, "socket"), "");
  const env = { ...process.env, PATH: r.path, HOME: r.home };
  assert.match(sandboxProblem(tree, join(r.home, "beside"), tmp, env)!, /a socket file outside/);
});

it("reads links and text from a branch as data", () => {
  for (const to of ["/etc", "../x", "a/../../x", "a/..", ".git/config", "..\\x", "C:/x"])
    assert.equal(linkLeaves("l", to), true, to);
  for (const to of ["a", "./a/b", "../a", ".."]) assert.equal(linkLeaves("d/e/l", to), false, to);
  assert.equal(codex.asData("@you\n<!-- x -->`\u001b[31m").search(/[@<>`\n\u001b[]/), -1);
  assert.equal(codex.asData("x".repeat(500)).length, 121);
});
