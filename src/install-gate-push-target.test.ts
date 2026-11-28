import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { irreversibleCommand } from "./install-gate-irreversible.js";
import {
  ALL_BRANCHES,
  defaultBranchPushed,
  followCd,
  gitDirs,
  implicitPushTargets,
  type PushDirs,
  UNREADABLE,
} from "./install-gate-push-target.js";

let root = "";
let savedGlobal: string | undefined;

/** A repository at `root/name` made of files, as `git init` leaves them; no git is run. */
function repo(name: string, head: string, config = ""): string {
  const dir = join(root, name);
  mkdirSync(join(dir, ".git", "objects"), { recursive: true });
  writeFileSync(join(dir, ".git", "HEAD"), head + "\n");
  writeFileSync(join(dir, ".git", "config"), "[core]\n\tbare = false\n" + config);
  return dir;
}

const onBranch = (name: string, branch: string, config = "") =>
  repo(name, `ref: refs/heads/${branch}`, config);

/** A linked worktree of `main` on `branch`: a `.git` file, its gitdir and `commondir`. */
function worktree(main: string, name: string, branch: string): string {
  const gitDir = join(main, ".git", "worktrees", name);
  mkdirSync(gitDir, { recursive: true });
  writeFileSync(join(gitDir, "HEAD"), `ref: refs/heads/${branch}\n`);
  writeFileSync(join(gitDir, "commondir"), "../..\n");
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, ".git"), `gitdir: ${gitDir}\n`);
  return dir;
}

before(() => {
  root = mkdtempSync(join(tmpdir(), "kit-push-target-"));
  savedGlobal = process.env.GIT_CONFIG_GLOBAL;
  process.env.GIT_CONFIG_GLOBAL = join(root, "global.gitconfig"); // absent until a test writes it
});

after(() => {
  if (savedGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL;
  else process.env.GIT_CONFIG_GLOBAL = savedGlobal;
  rmSync(root, { recursive: true, force: true });
});

describe("implicitPushTargets: the branch a push with no refspec updates", () => {
  it("reads the current branch, from the repository root or a subdirectory", () => {
    const main = onBranch("on-main", "main");
    mkdirSync(join(main, "src", "deep"), { recursive: true });
    assert.deepEqual(implicitPushTargets(main, "none"), ["main"]);
    assert.deepEqual(implicitPushTargets(join(main, "src", "deep"), "head"), ["main"]);
    assert.deepEqual(implicitPushTargets(onBranch("on-feat", "feat/x"), "none"), ["feat/x"]);
  });

  it("a detached HEAD or no repository updates nothing; an unreadable HEAD is null", () => {
    assert.deepEqual(implicitPushTargets(repo("detached", "a".repeat(40)), "none"), []);
    const outside = join(root, "not-a-repo");
    mkdirSync(outside, { recursive: true });
    assert.deepEqual(implicitPushTargets(outside, "none"), []);
    assert.equal(implicitPushTargets(repo("garbled", "not a ref"), "none"), null);
    const broken = join(root, "broken-link");
    mkdirSync(broken, { recursive: true });
    writeFileSync(join(broken, ".git"), "no gitdir line\n");
    assert.equal(implicitPushTargets(broken, "none"), null);
  });

  it("follows a worktree's .git file, and reads push config from the common dir", () => {
    const main = onBranch("wt-main", "main", '[branch "feat"]\n\tmerge = refs/heads/main\n');
    const wt = worktree(main, "wt-feat", "feat");
    assert.deepEqual(implicitPushTargets(wt, "none"), ["feat"]);
    writeFileSync(
      join(main, ".git", "config"),
      '[push]\n\tdefault = upstream\n[branch "feat"]\n\tmerge = refs/heads/main\n',
    );
    assert.deepEqual(implicitPushTargets(wt, "none"), ["main"], "push.default=upstream");
    assert.deepEqual(implicitPushTargets(wt, "head"), ["feat"], "HEAD pushes to the same name");
  });

  it("push.default matching and nothing, a * push refspec, and the global config", () => {
    assert.deepEqual(
      implicitPushTargets(onBranch("m1", "feat", "[push]\n\tdefault = matching\n"), "none"),
      [ALL_BRANCHES],
    );
    assert.deepEqual(
      implicitPushTargets(onBranch("m2", "main", "[push]\n  default = nothing ; x\n"), "none"),
      [],
    );
    const star = '[remote "origin"]\n\tpush = refs/heads/*:refs/heads/*\n';
    assert.deepEqual(implicitPushTargets(onBranch("m3", "feat", star), "none"), [ALL_BRANCHES]);
    const headSpec = '[remote "origin"]\n\tpush = HEAD:refs/heads/main\n';
    assert.deepEqual(implicitPushTargets(onBranch("m4", "feat", headSpec), "none"), ["main"]);
    writeFileSync(process.env.GIT_CONFIG_GLOBAL!, "[push]\n\tdefault = matching\n");
    assert.deepEqual(implicitPushTargets(onBranch("g1", "feat"), "none"), [ALL_BRANCHES]);
    const local = onBranch("g2", "feat", "[push]\n\tdefault = simple\n");
    assert.deepEqual(implicitPushTargets(local, "none"), ["feat"], "the repository's value wins");
    rmSync(process.env.GIT_CONFIG_GLOBAL!);
  });
});

describe("push dirs: cd, git -C and the options that hide the repository", () => {
  it("adds each cd and resolves -C against every directory", () => {
    const dirs: PushDirs = [root];
    followCd(dirs, ["cd", "sub"]);
    followCd(dirs, ["cd", "$X"]);
    followCd(dirs, ["ls", "other"]);
    assert.deepEqual(dirs, [root, join(root, "sub"), null]);
    assert.deepEqual(gitDirs(["-C", "a"], [root, null]), [join(root, "a"), null]);
    assert.deepEqual(gitDirs(["--git-dir=x"], [root]), [null]);
    assert.deepEqual(gitDirs(["-c", "push.default=matching"], [root]), [null]);
    assert.deepEqual(gitDirs(["-c", "user.name=x"], [root]), [root]);
    assert.equal(gitDirs([], undefined), undefined);
  });

  it("names the default branch, every branch, or an unreadable one", () => {
    const feat = onBranch("d-feat", "feat");
    assert.equal(defaultBranchPushed([feat], "none"), null);
    assert.equal(defaultBranchPushed([feat, onBranch("d-main", "master")], "none"), "master");
    assert.equal(defaultBranchPushed([feat, null], "head"), UNREADABLE);
  });
});

describe("gate-bash: a push with no refspec on the default branch", () => {
  const blocked: Array<[string, string]> = [
    ["git push", "git push with no refspec to main"],
    ["git push origin", "git push with no refspec to main"],
    ["git push -u origin HEAD", "git push HEAD to main"],
    ["git push origin @", "git push @ to main"],
    ["npm test && git push", "git push with no refspec to main"],
  ];

  it("refuses the implicit spellings on main, as it refuses git push origin main", () => {
    const main = onBranch("gate-main", "main");
    for (const [command, named] of blocked) {
      assert.deepEqual(irreversibleCommand(command, main), {
        kind: "push to the default branch",
        named,
      });
    }
    const feat = onBranch("gate-feat", "feat");
    // The shell tokenizer reads a backslash as an escape: a Windows path is written with `/`.
    const shellPath = main.replace(/\\/g, "/");
    assert.equal(irreversibleCommand(`cd ${shellPath} && git push`, feat)?.named, blocked[0]![1]);
    assert.equal(
      irreversibleCommand(`git -C ${shellPath} push origin HEAD`, feat)?.named,
      blocked[2]![1],
    );
  });

  it("allows the same spellings on a feature branch, and tags or another branch from main", () => {
    const feat = onBranch("allow-feat", "feat");
    for (const [command] of blocked)
      assert.equal(irreversibleCommand(command, feat), null, command);
    const main = onBranch("allow-main", "main");
    assert.equal(irreversibleCommand("git push --tags", main), null);
    assert.equal(irreversibleCommand("git push origin feat", main), null);
    assert.equal(irreversibleCommand("git push", undefined), null, "no directory: the text only");
  });

  it("refuses when the branch cannot be read (fail-closed)", () => {
    const feat = onBranch("unread-feat", "feat");
    assert.deepEqual(irreversibleCommand("cd $DIR && git push", feat), {
      kind: "push whose target branch cannot be read",
      named: "git push with no refspec: the current branch could not be read",
    });
    assert.match(
      irreversibleCommand("git push", repo("unread", "junk"))?.kind ?? "",
      /cannot be read/,
    );
  });
});
