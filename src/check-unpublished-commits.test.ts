import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  MAX_LINKED_WORKTREES,
  MAX_UNPUBLISHED_AGE_HOURS,
  MAX_UNPUBLISHED_COMMITS,
  checkUnpublishedCommits,
  unpublishedRow,
} from "./check-unpublished-commits.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = 1_800_000_000;
const HOUR = 3600;

describe("unpublishedRow", () => {
  it("passes on a few fresh commits", () => {
    const row = unpublishedRow({ commits: 3, oldest: NOW - 2 * HOUR, worktrees: 1 }, NOW);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /3 commit\(s\).*2 h old; 1 linked worktree/);
  });

  it("passes when nothing is unpublished", () => {
    const row = unpublishedRow({ commits: 0, oldest: null, worktrees: 0 }, NOW);
    assert.equal(row.status, "pass");
    assert.doesNotMatch(row.detail, /oldest/);
  });

  it("warns on more commits than the limit", () => {
    const row = unpublishedRow(
      { commits: MAX_UNPUBLISHED_COMMITS + 1, oldest: NOW - HOUR, worktrees: 0 },
      NOW,
    );
    assert.equal(row.status, "warn");
    assert.match(row.detail, /more than 20 commits/);
    assert.match(row.suggestion ?? "", /only the owner can/);
  });

  it("warns on a commit a day old, at the boundary", () => {
    const row = unpublishedRow(
      { commits: 1, oldest: NOW - MAX_UNPUBLISHED_AGE_HOURS * HOUR, worktrees: 0 },
      NOW,
    );
    assert.equal(row.status, "warn");
    assert.match(row.detail, /older than 24 h/);
  });

  it("warns on more worktrees than the limit", () => {
    const row = unpublishedRow(
      { commits: 0, oldest: null, worktrees: MAX_LINKED_WORKTREES + 1 },
      NOW,
    );
    assert.equal(row.status, "warn");
    assert.match(row.detail, /more than 20 worktrees/);
  });

  it("names every limit that is passed", () => {
    const row = unpublishedRow({ commits: 227, oldest: NOW - 96 * HOUR, worktrees: 70 }, NOW);
    assert.match(row.detail, /more than 20 commits, older than 24 h, more than 20 worktrees/);
  });
});

/** A repository with a bare remote; git reads no config but the fixture's. */
function fixture(t: { after(fn: () => void): void }) {
  const base = mkdtempSync(join(tmpdir(), "kit-unpublished-"));
  t.after(() => rmTemp(base));
  const root = join(base, "project");
  const remote = join(base, "remote.git");
  const home = join(base, "home");
  mkdirSync(root, { recursive: true });
  mkdirSync(home, { recursive: true });
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith("GIT_")) delete env[k];
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    GIT_CONFIG_GLOBAL: join(home, ".gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "t",
    GIT_AUTHOR_EMAIL: "t@example.invalid",
    GIT_COMMITTER_NAME: "t",
    GIT_COMMITTER_EMAIL: "t@example.invalid",
  });
  const git = (cwd: string, ...args: string[]): void => {
    execFileSync("git", args, { cwd, env, stdio: "ignore" });
  };
  let n = 0;
  const commit = (): void => {
    n++;
    writeFileSync(join(root, `f${n}.txt`), String(n));
    git(root, "add", ".");
    git(root, "-c", `core.hooksPath=${join(base, "nohooks")}`, "commit", "-q", "-m", `c${n}`);
  };
  git(root, "init", "-q", "-b", "main");
  return { base, root, remote, env, git, commit };
}

describe("checkUnpublishedCommits", () => {
  it("has no row outside git", async (t) => {
    const base = mkdtempSync(join(tmpdir(), "kit-unpublished-nogit-"));
    t.after(() => rmTemp(base));
    assert.deepEqual(await checkUnpublishedCommits(base), []);
  });

  it("has no row when the repository has no remote", async (t) => {
    const f = fixture(t);
    f.commit();
    assert.deepEqual(await checkUnpublishedCommits(f.root, f.env), []);
  });

  it("counts local commits no remote ref contains, and linked worktrees", async (t) => {
    const f = fixture(t);
    f.git(f.base, "init", "-q", "--bare", f.remote);
    f.git(f.root, "remote", "add", "origin", f.remote);
    f.commit();
    f.git(f.root, "push", "-q", "origin", "main");
    f.commit();
    f.commit();
    f.git(f.root, "worktree", "add", "-q", "-b", "side", join(f.base, "wt"));
    const now = Math.floor(Date.now() / 1000);
    const [row] = await checkUnpublishedCommits(f.root, f.env, now);
    assert.equal(row?.status, "pass");
    assert.match(row?.detail ?? "", /^2 commit\(s\) in checked-out worktrees are on no remote/);
    assert.match(row?.detail ?? "", /; 1 linked worktree\(s\)$/);

    const [later] = await checkUnpublishedCommits(f.root, f.env, now + 25 * HOUR);
    assert.equal(later?.status, "warn");
    assert.match(later?.detail ?? "", /older than 24 h/);

    f.git(f.root, "push", "-q", "origin", "main");
    const [after] = await checkUnpublishedCommits(f.root, f.env, now + 25 * HOUR);
    assert.equal(after?.status, "pass");
    assert.match(after?.detail ?? "", /^0 commit\(s\)/);

    // A kept branch that no worktree has checked out is not counted.
    f.git(f.root, "checkout", "-q", "-b", "kept");
    f.commit();
    f.git(f.root, "checkout", "-q", "main");
    const [kept] = await checkUnpublishedCommits(f.root, f.env, now + 25 * HOUR);
    assert.match(kept?.detail ?? "", /^0 commit\(s\)/);
  });
  it(
    "runs no program named by repo-local config",
    { skip: process.platform === "win32" && "needs a POSIX shell script as the planted program" },
    async (t) => {
      const f = fixture(t);
      f.git(f.base, "init", "-q", "--bare", f.remote);
      f.git(f.root, "remote", "add", "origin", f.remote);
      f.commit();
      const marker = join(f.base, "ran");
      const planted = join(f.base, "planted.sh");
      writeFileSync(planted, `#!/bin/sh\ntouch '${marker}'\nexit 1\n`);
      chmodSync(planted, 0o755);
      f.git(f.root, "config", "log.showSignature", "true");
      f.git(f.root, "config", "gpg.program", planted);
      f.git(f.root, "config", "core.fsmonitor", planted);
      const [row] = await checkUnpublishedCommits(f.root, f.env);
      assert.match(row?.detail ?? "", /^1 commit\(s\)/);
      assert.equal(existsSync(marker), false);
    },
  );
});
