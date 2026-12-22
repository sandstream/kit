/** The built CLI with a temporary home and stand-ins for gh, codex, systemctl and crontab on PATH. */
import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { persistenceCommand } from "../install-gate-persistence.js";
import { workerId, workerPaths } from "../pr-worker.js";
import { cronEntry } from "../pr-worker-schedule.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI = resolve(import.meta.dirname, "..", "cli.js");
const GITHUB = "https://github.com";
const POSIX_ONLY =
  process.platform === "win32" ? "the stand-ins for gh and crontab are shell scripts" : false;

const TOOLS: Record<string, string> = {
  gh: `case "$2" in user) echo person;; *) echo '["main",true]';; esac`,
  codex: "exit 0",
  systemctl: "exit 1", // no systemd user session: the cron fallback
  crontab: `if [ "$1" = -l ]; then cat "$HOME/tab"; else cat "$1" > "$HOME/tab"; fi`,
};

function computer(t: TestContext, tools: Record<string, string> = TOOLS) {
  const home = mkdtempSync(join(tmpdir(), "kit-prw-cli-"));
  t.after(() => rmTemp(home));
  const bin = join(home, "bin");
  const repo = join(home, "repo");
  const action = join(repo, ".github", "actions", "pr-follow-up");
  mkdirSync(bin);
  mkdirSync(action, { recursive: true });
  writeFileSync(join(action, "follow-up.mjs"), "");
  for (const [name, body] of Object.entries(tools))
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  execFileSync("git", ["init", "-q", repo]);
  execFileSync("git", ["-C", repo, "remote", "add", "origin", `${GITHUB}/team/sample.git`]);
  const tab = join(home, "tab");
  writeFileSync(tab, "0 1 * * * backup\n");
  const kit = (env: Record<string, string>, ...args: string[]) => {
    const r = spawnSync(process.execPath, [CLI, "pr-worker", ...args], {
      cwd: repo,
      encoding: "utf8",
      input: "team/sample\n",
      env: {
        ...process.env,
        CLAUDECODE: "",
        CODEX_THREAD_ID: "",
        HOME: home,
        USERPROFILE: home,
        PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
        GH_TOKEN: "only-in-this-terminal",
        KIT_IDENTITY_DIR: join(home, "identity"),
        ...env,
      },
    });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  return { home, tab, kit, written: () => existsSync(join(home, ".kit", "pr-worker")) };
}

describe("kit pr-worker install: a person, and only after the checks", () => {
  it("names the agents itself: nothing by default, nothing unknown", (t) => {
    const { kit, written } = computer(t, {});
    for (const words of [["install"], ["install", "sh"], ["install", "codex", "x;y"], []]) {
      const r = kit({}, ...words);
      assert.equal(r.code, 1, r.out);
      assert.match(r.out, /usage: kit pr-worker/);
    }
    assert.equal(written(), false);
  });

  it("refuses piped input and an agent's session, and says what it would allow", (t) => {
    if (POSIX_ONLY || process.platform !== "linux") return t.skip("needs the cron stand-in");
    const { kit, tab, written } = computer(t);
    const sessions: Record<string, string>[] = [{}, { CLAUDECODE: "1" }, { CODEX_THREAD_ID: "x" }];
    for (const env of sessions) {
      const r = kit(env, "install", "codex");
      assert.equal(r.code, 1, r.out);
      assert.match(r.out, /runs as you: your GitHub login \(person\)/);
      assert.match(r.out, /not installed: this needs a person at a terminal/);
      assert.doesNotMatch(r.out, /cloud session/);
    }
    assert.equal(written(), false);
    assert.equal(readFileSync(tab, "utf8"), "0 1 * * * backup\n");
  });

  it("--dry-run shows the files and commands, warns about claude, holds no token", (t) => {
    if (POSIX_ONLY || process.platform !== "linux") return t.skip("needs the cron stand-in");
    const { kit, written } = computer(t, { ...TOOLS, claude: "exit 0" });
    const r = kit({ KIT_READ_ONLY: "1" }, "install", "codex", "claude", "--dry-run");
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /git clone https:\/\/github\.com\/team\/sample\.git /);
    assert.match(r.out, /\*\/5 \* \* \* \* .*'pr-worker' 'run' 'sample-[0-9a-f]{8}-codex'/);
    assert.match(r.out, /claude:.*two sessions\s+push to the same branch/);
    assert.doesNotMatch(r.out, /only-in-this-terminal/);
    assert.equal(written(), false);
  });

  it("names what is missing and writes nothing", (t) => {
    if (POSIX_ONLY) return t.skip(POSIX_ONLY);
    const { kit, written } = computer(t, { ...TOOLS, gh: "exit 1" });
    const r = kit({}, "install", "agy", "--dry-run");
    assert.equal(r.code, 1);
    assert.match(r.out, /✗ GitHub CLI signed in.*gh auth login/);
    assert.match(r.out, /✗ the agy command/);
    assert.equal(written(), false);
  });
});

describe("kit pr-worker status, remove and run", () => {
  it("status shows the last run; remove takes only its own line and record", (t) => {
    if (POSIX_ONLY) return t.skip(POSIX_ONLY);
    const { home, tab, kit } = computer(t);
    assert.match(kit({}, "status").out, /not installed/);
    const id = workerId("team/sample", "codex");
    const paths = workerPaths(home, id);
    mkdirSync(paths.checkout, { recursive: true });
    const state = { repo: "team/sample", agent: "codex", branch: "main", scheduler: "cron" };
    writeFileSync(paths.state, JSON.stringify({ ...state, path: "/bin", context: {} }));
    const at = new Date().toISOString();
    writeFileSync(paths.last, JSON.stringify({ at, result: "refused", detail: "why" }));
    assert.match(kit({}, "status").out, /not loaded/);
    writeFileSync(tab, `0 1 * * * backup\n${cronEntry({ id, command: ["/n"] })}\n`);
    const [row] = JSON.parse(kit({}, "status", "--json").out.replace(/^[^{]*/, "")).workers;
    assert.deepEqual([row.scheduled, row.lastRun, row.lastResult], [true, at, "refused: why"]);
    assert.notEqual(kit({ KIT_READ_ONLY: "1" }, "remove", "codex").code, 0);
    assert.equal(kit({}, "remove", "codex", "--dry-run").code, 2);
    assert.equal(kit({}, "remove", "codex").code, 0);
    assert.equal(readFileSync(tab, "utf8"), "0 1 * * * backup\n");
    assert.deepEqual([existsSync(paths.state), existsSync(paths.checkout)], [false, true]);
  });

  it("run takes only an installed id, and never from an agent", (t) => {
    const { kit } = computer(t, {});
    assert.match(kit({}, "run", "../../x-codex").out, /no installed worker/);
    assert.match(kit({ CLAUDECODE: "1" }, "run", "a-codex").out, /an agent does not start/);
  });

  it("gate-bash refuses install and run by any runner; the rest passes", () => {
    for (const command of [
      "kit pr-worker install codex",
      "kit --non-interactive pr-worker install codex agy",
      "npx -y sandstream-kit pr-worker install codex",
      "node dist/cli.js pr-worker run kit-0a1b2c3d-codex",
      "sh -c 'kit pr-worker install agy'",
      "cd /x && script -qc 'kit pr-worker install codex' /dev/null",
    ])
      assert.match(persistenceCommand(command)?.kind ?? "", /pull request worker/, command);
    for (const command of [
      "kit pr-worker status",
      "kit pr-worker remove codex",
      "kit pr-worker install codex --dry-run",
      "npm run install",
      "node scripts/run.mjs pr-worker",
      "git commit -m 'kit pr-worker install codex'",
      "grep -rn 'pr-worker install' docs",
    ])
      assert.equal(persistenceCommand(command), null, command);
  });
});
