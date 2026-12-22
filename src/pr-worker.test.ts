import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  FOLLOW_UP,
  readLast,
  readState,
  rotateLog,
  runWorker,
  takeLock,
  workerEnv,
  workerId,
  workerPaths,
  type WorkerState,
} from "./pr-worker.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** This machine's git settings (a proxy, `insteadOf`, signing) stay out of the fixture. */
const PLAIN_GIT = {
  GIT_CONFIG_COUNT: "0",
  GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null",
};
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-C", cwd, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    env: { ...process.env, ...PLAIN_GIT },
  }).trim();

/** A worker with a GitHub origin over ssh, where "ssh" is a script that serves `upstream`. */
function worker(t: TestContext, script: string) {
  const home = fs.realpathSync.native(fs.mkdtempSync(join(tmpdir(), "kit-prw-")));
  t.after(() => rmTemp(home));
  const upstream = join(home, "upstream");
  fs.mkdirSync(join(upstream, ...FOLLOW_UP.slice(0, -1)), { recursive: true });
  execFileSync("git", ["init", "-q", "-b", "main", upstream]);
  const commit = (content: string) => {
    fs.writeFileSync(join(upstream, ...FOLLOW_UP), content);
    git(upstream, "add", "-A");
    git(upstream, "commit", "-q", "-m", "x");
  };
  commit(script);
  const ssh = join(home, "ssh.cjs");
  const serve = `["upload-pack", ${JSON.stringify(upstream)}], { stdio: "inherit" }`;
  fs.writeFileSync(ssh, `require("child_process").spawnSync("git", ${serve});`);
  const quoted = [process.execPath, ssh].map((p) => `"${p.replaceAll("\\", "/")}"`).join(" ");
  const state: WorkerState = {
    repo: "team/sample",
    agent: "codex",
    branch: "main",
    scheduler: "cron",
    path: process.env.PATH ?? process.env.Path ?? "",
    context: { ...PLAIN_GIT, GIT_SSH_COMMAND: quoted, GIT_SSH_VARIANT: "ssh" },
  };
  const paths = workerPaths(home, workerId(state.repo, state.agent));
  fs.mkdirSync(paths.dir, { recursive: true });
  execFileSync("git", ["clone", "-q", upstream, paths.checkout], { stdio: "ignore" });
  git(paths.checkout, "remote", "set-url", "origin", "git@github.com:team/sample.git");
  return { paths, state, commit, checkout: paths.checkout };
}
const READY = () => null;
const SAYS = (text: string) => `console.log(${JSON.stringify(text)}, ...process.argv.slice(2));`;

it("fast-forwards to the default branch, then runs that version of the worker", async (t) => {
  const w = worker(t, SAYS("old"));
  w.commit(SAYS("new"));
  const last = await runWorker(w.paths, w.state, READY);
  assert.deepEqual([last?.result, last?.detail], ["ok", "a repair was run"]);
  assert.match(fs.readFileSync(w.paths.log, "utf8"), /^new work team\/sample codex\n/);
  assert.deepEqual([readLast(w.paths)?.at, fs.existsSync(w.paths.lock)], [last?.at, false]);
  w.commit("process.exit(1)");
  assert.equal((await runWorker(w.paths, w.state, READY))?.result, "failed");
  w.commit("// idle");
  assert.match((await runWorker(w.paths, w.state, READY))!.detail, /no repair was queued/);
});

it("starts nothing, and so claims nothing, without kit's gates or a clean default branch", async (t) => {
  const w = worker(t, SAYS("ran"));
  const refused = async (why: RegExp, ready?: () => null) => {
    const last = await runWorker(w.paths, w.state, ready);
    assert.match(`${last?.result}: ${last?.detail}`, why);
  };
  await refused(/^refused: kit's gates for codex are not in force.*`kit pr-worker install codex`/);
  const start = git(w.checkout, "rev-parse", "HEAD");
  git(w.checkout, "switch", "-q", "-c", "pr-branch");
  await refused(/not on the default branch main/, READY);
  git(w.checkout, "switch", "-q", "main");
  fs.writeFileSync(join(w.checkout, ...FOLLOW_UP), SAYS("changed"));
  await refused(/a tracked file is changed/, READY);
  git(w.checkout, "commit", "-q", "-a", "-m", "own");
  await refused(/holds commits/, READY);
  git(w.checkout, "reset", "-q", "--hard", start);
  git(w.checkout, "remote", "set-url", "origin", "git@github.com:other/sample.git");
  await refused(/origin is not team\/sample/, READY);
  git(w.checkout, "remote", "set-url", "origin", "git@github.com:team/sample.git");
  w.state.context.GIT_SSH_COMMAND = "false";
  await refused(/git fetch failed/, READY);
  assert.doesNotMatch(fs.readFileSync(w.paths.log, "utf8"), /^(?:ran|changed) work/m);
});

it("one run at a time; a dead or two-hour-old lock is taken over", async (t) => {
  const w = worker(t, "");
  fs.writeFileSync(w.paths.lock, JSON.stringify({ pid: process.pid, at: Date.now() }));
  assert.equal(await runWorker(w.paths, w.state, READY), null);
  assert.equal(takeLock(w.paths.lock, Date.now() + 3 * 3_600_000), true);
  fs.writeFileSync(w.paths.lock, "{ half a line");
  assert.equal(takeLock(w.paths.lock), true);
});

it("the log is private, cut off per run, and kept in two files", async (t) => {
  const w = worker(t, `process.stdout.write("x".repeat(3_000_000));`);
  await runWorker(w.paths, w.state, READY);
  const size = fs.statSync(w.paths.log).size;
  assert.ok(size > 1_000_000 && size < 1_001_000, String(size));
  if (process.platform !== "win32") assert.equal(fs.statSync(w.paths.log).mode & 0o777, 0o600);
  rotateLog(w.paths);
  assert.deepEqual([fs.statSync(w.paths.log).size, fs.existsSync(`${w.paths.log}.1`)], [0, true]);
});

it("the worker gets the recorded PATH; ids stay apart; a changed record is not used", (t) => {
  const env = workerEnv({ path: "/a", context: { CODEX_HOME: "/c" } }, { Path: "/x", HOME: "/h" });
  assert.deepEqual(env, { HOME: "/h", CODEX_HOME: "/c", PATH: "/a", GIT_TERMINAL_PROMPT: "0" });
  assert.notEqual(workerId("a-b/c", "codex"), workerId("a/b-c", "codex"));
  assert.match(workerId("Team/My.Repo", "agy"), /^my-repo-[0-9a-f]{8}-agy$/);
  const { paths, state } = worker(t, "");
  for (const bad of [{ repo: "../x" }, { agent: "sh" }, { branch: "--upload-pack=x" }]) {
    fs.writeFileSync(paths.state, JSON.stringify({ ...state, ...bad }));
    assert.equal(readState(paths), null);
  }
});
