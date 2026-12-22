import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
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
import {
  cronEntry,
  editCrontab,
  schedulePlan,
  systemdWord,
  windowsWord,
  type Entry,
} from "./pr-worker-schedule.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const entry = (dir: string): Entry => ({
  id: "kit-0a1b2c3d-codex",
  command: ["/opt/no de/node", "/opt/k&t/cli.js", "pr-worker", "run", "kit-0a1b2c3d-codex"],
  dir,
  home: dir,
  uid: 501,
});

describe("pr-worker schedule entries", () => {
  it("launchd: every 300 seconds, in the user's domain, no log of its own", () => {
    const plan = schedulePlan("launchd", entry("/h"));
    const plist = plan.files[0]!.content;
    assert.match(plan.files[0]!.path, /LaunchAgents.com\.sandstream\.kit-pr-worker\./);
    assert.match(plist, /<key>StartInterval<\/key>\s*<integer>300<\/integer>/);
    assert.match(plist, /<string>\/opt\/k&amp;t\/cli\.js<\/string>\s*<string>pr-worker</);
    assert.deepEqual(plan.start.at(-1)!.args.slice(0, 2), ["bootstrap", "gui/501"]);
  });

  it("launchd: macOS itself accepts the plist", (t) => {
    if (process.platform !== "darwin") return t.skip("plutil exists on macOS only");
    const input = schedulePlan("launchd", entry("/h")).files[0]!.content;
    execFileSync("plutil", ["-lint", "-"], { input });
  });

  it("systemd: a timer and a oneshot service, with systemd's own expansions switched off", () => {
    const [service, timer] = schedulePlan("systemd", entry("/h")).files;
    assert.match(service!.content, /Type=oneshot\nExecStart="\/opt\/no de\/node" /);
    assert.match(timer!.content, /OnCalendar=\*:0\/5\n/);
    assert.equal(systemdWord('/a "b"\\c %h $X'), '"/a \\"b\\"\\\\c %%h $$X"');
  });

  it("Task Scheduler: one instance, on battery too, words quoted as Windows splits them", () => {
    const file = schedulePlan("schtasks", entry("/h")).files[0]!;
    assert.equal(file.encoding, "utf16le");
    assert.match(file.content, /<Interval>PT5M<.*[\s\S]*<MultipleInstancesPolicy>IgnoreNew</);
    assert.match(file.content, /<Command>\/opt\/no de\/node<\/Command>/);
    assert.equal(windowsWord('C:\\a b\\"c\\'), '"C:\\a b\\\\\\"c\\\\"');
  });

  it("Task Scheduler: Windows itself accepts the task (CI only, removed again)", (t) => {
    if (process.platform !== "win32" || process.env.GITHUB_ACTIONS !== "true")
      return t.skip("registers a task: only on a disposable Windows runner");
    const dir = mkdtempSync(join(tmpdir(), "kit-task-"));
    const own = { ...entry(dir), id: `citest-${process.pid}-codex` };
    const plan = schedulePlan("schtasks", { ...own, command: [process.execPath, "--version"] });
    const run = (s: { file: string; args: string[] }) => execFileSync(s.file, s.args);
    writeFileSync(plan.files[0]!.path, plan.files[0]!.content, "utf16le");
    t.after(() => rmTemp(dir));
    run(plan.start[0]!);
    run(plan.query);
    run(plan.stop.at(-1)!);
    assert.throws(() => run(plan.query));
  });

  it("cron: replaces and removes only its own line, and escapes %", () => {
    const mine = cronEntry({ id: "a-1-codex", command: ["/n", "/it's 5%/cli.js"] });
    assert.equal(
      mine,
      `*/5 * * * * '/n' '/it'\\''s 5\\%/cli.js' >/dev/null 2>&1 # kit-pr-worker a-1-codex`,
    );
    const others = "MAILTO=me\n0 1 * * * backup # kit-pr-worker b-2-codex\n";
    const once = editCrontab(others, "a-1-codex", mine);
    assert.equal(editCrontab(once, "a-1-codex", mine), once);
    assert.equal(editCrontab(once, "a-1-codex", null), others);
    assert.throws(() => schedulePlan("cron", { ...entry("/h"), command: ["/a\n* * * * * x"] }));
  });
});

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

/**
 * A worker whose checkout has a GitHub origin over ssh, where "ssh" is a script that answers from a
 * local folder. `upstream` is that folder: a commit there is a merge into the default branch.
 */
function worker(t: TestContext, script: string) {
  const home = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-prw-")));
  t.after(() => rmTemp(home));
  const upstream = join(home, "upstream");
  mkdirSync(join(upstream, ...FOLLOW_UP.slice(0, -1)), { recursive: true });
  execFileSync("git", ["init", "-q", "-b", "main", upstream]);
  const commit = (content: string) => {
    writeFileSync(join(upstream, ...FOLLOW_UP), content);
    git(upstream, "add", "-A");
    git(upstream, "commit", "-q", "-m", "x");
  };
  commit(script);
  const ssh = join(home, "ssh.mjs");
  writeFileSync(
    ssh,
    `import { spawnSync } from "node:child_process";
process.exit(spawnSync("git", ["upload-pack", ${JSON.stringify(upstream)}], { stdio: "inherit" }).status ?? 1);`,
  );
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
  mkdirSync(paths.dir, { recursive: true });
  execFileSync("git", ["clone", "-q", upstream, paths.checkout], { stdio: "ignore" });
  git(paths.checkout, "remote", "set-url", "origin", "git@github.com:team/sample.git");
  return { paths, state, commit, checkout: paths.checkout };
}
const SAYS = (text: string) => `console.log(${JSON.stringify(text)}, ...process.argv.slice(2));`;

describe("pr-worker run: the checkout", () => {
  it("fast-forwards to the default branch, then runs that version of the worker", async (t) => {
    const w = worker(t, SAYS("old"));
    w.commit(SAYS("new"));
    const last = await runWorker(w.paths, w.state);
    assert.deepEqual([last?.result, last?.detail], ["ok", "a repair was run"]);
    assert.match(readFileSync(w.paths.log, "utf8"), /^new work team\/sample codex\n/);
    assert.equal(readLast(w.paths)?.at, last?.at);
    assert.equal(existsSync(w.paths.lock), false);
  });

  it("does not start in a checkout that is not a clean default branch", async (t) => {
    const w = worker(t, SAYS("ran"));
    const refused = async (why: RegExp) => {
      const last = await runWorker(w.paths, w.state);
      assert.equal(last?.result, "refused");
      assert.match(last!.detail, why);
    };
    const start = git(w.checkout, "rev-parse", "HEAD");
    git(w.checkout, "switch", "-q", "-c", "pr-branch");
    await refused(/not on the default branch main/);
    git(w.checkout, "switch", "-q", "main");
    writeFileSync(join(w.checkout, ...FOLLOW_UP), SAYS("changed"));
    await refused(/a tracked file is changed/);
    git(w.checkout, "commit", "-q", "-a", "-m", "own");
    await refused(/holds commits/);
    git(w.checkout, "reset", "-q", "--hard", start);
    git(w.checkout, "remote", "set-url", "origin", "git@github.com:other/sample.git");
    await refused(/origin is not team\/sample/);
    git(w.checkout, "remote", "set-url", "origin", "git@github.com:team/sample.git");
    w.state.context.GIT_SSH_COMMAND = "false";
    await refused(/git fetch failed/);
    assert.doesNotMatch(readFileSync(w.paths.log, "utf8"), /^(?:ran|changed) work/m);
  });

  it("records a failure, and an idle run as nothing queued", async (t) => {
    const w = worker(t, "process.exit(1)");
    assert.equal((await runWorker(w.paths, w.state))?.result, "failed");
    w.commit("// idle");
    assert.match((await runWorker(w.paths, w.state))!.detail, /no repair was queued for codex/);
  });
});

describe("pr-worker run: lock, log and environment", () => {
  it("one run at a time; a dead or two-hour-old lock is taken over", async (t) => {
    const w = worker(t, "");
    writeFileSync(w.paths.lock, JSON.stringify({ pid: process.pid, at: Date.now() }));
    assert.equal(await runWorker(w.paths, w.state), null);
    assert.equal(takeLock(w.paths.lock, Date.now() + 3 * 3_600_000), true);
    writeFileSync(w.paths.lock, "{ half a line");
    assert.equal(takeLock(w.paths.lock), true);
  });

  it("the log is private, cut off per run, and kept in two files", async (t) => {
    const w = worker(t, `process.stdout.write("x".repeat(3_000_000));`);
    await runWorker(w.paths, w.state);
    const size = statSync(w.paths.log).size;
    assert.ok(size > 1_000_000 && size < 1_001_000, String(size));
    if (process.platform !== "win32") assert.equal(statSync(w.paths.log).mode & 0o777, 0o600);
    rotateLog(w.paths);
    assert.deepEqual([statSync(w.paths.log).size, existsSync(`${w.paths.log}.1`)], [0, true]);
  });

  it("the worker gets the recorded PATH; ids stay apart; a changed record is not used", (t) => {
    const env = workerEnv(
      { path: "/a", context: { CODEX_HOME: "/c" } },
      { Path: "/x", HOME: "/h" },
    );
    assert.deepEqual(env, { HOME: "/h", CODEX_HOME: "/c", PATH: "/a", GIT_TERMINAL_PROMPT: "0" });
    assert.notEqual(workerId("a-b/c", "codex"), workerId("a/b-c", "codex"));
    assert.match(workerId("Team/My.Repo", "agy"), /^my-repo-[0-9a-f]{8}-agy$/);
    const { paths, state } = worker(t, "");
    for (const bad of [{ repo: "../x" }, { agent: "sh" }, { branch: "--upload-pack=x" }]) {
      writeFileSync(paths.state, JSON.stringify({ ...state, ...bad }));
      assert.equal(readState(paths), null);
    }
  });
});
