import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { changedTracked, changedUnder, dirtyRemoval } from "./install-gate-rm-dirty.js";
import { removedPaths, interpreterRemovals } from "./install-gate-interp-remove.js";
import { irreversibleCommand } from "./install-gate-irreversible.js";
import { decideBashGate } from "./install-gate.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DISCARD = "discards uncommitted work";

let repo = "";
let outside = "";

const git = (...args: string[]) =>
  execFileSync(
    "git",
    ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args],
    { cwd: repo, stdio: "ignore", windowsHide: true },
  );

function write(rel: string, text: string): void {
  mkdirSync(join(repo, rel, ".."), { recursive: true });
  writeFileSync(join(repo, rel), text);
}

// A scratch repository: `src` and `lib` hold modified and staged tracked files, `docs` is clean,
// `tmp` holds only untracked files, `gone` had its only file deleted.
before(() => {
  repo = realpathSync(mkdtempSync(join(tmpdir(), "kit-rm-dirty-")));
  outside = realpathSync(mkdtempSync(join(tmpdir(), "kit-rm-plain-")));
  git("init", "-q");
  for (const f of ["src/a.ts", "src/b.ts", "lib/c.ts", "docs/d.md", "gone/e.txt"])
    write(f, "one\n");
  git("add", ".");
  git("commit", "-q", "-m", "init");
  write("src/a.ts", "changed\n");
  write("lib/c.ts", "staged\n");
  git("add", "lib/c.ts");
  write("tmp/scratch.txt", "untracked\n");
  execFileSync("git", ["rm", "-q", "gone/e.txt"], { cwd: repo, windowsHide: true });
  mkdirSync(join(outside, "build"));
});
after(() => {
  rmTemp(repo);
  rmTemp(outside);
});

describe("install gate: rm -r over uncommitted tracked work", () => {
  // Each passed gate-bash with exit 0 on main 47b4a7cf.
  const refused: Array<[string, string]> = [
    ["rm -rf src", "rm -r src"],
    ["rm -r lib", "rm -r lib"],
    ["rm -fr ./src", "rm -r ./src"],
    ["rm -R docs src", "rm -r src"],
    ["rm --recursive --force src/", "rm -r src/"],
    ["rm -rf src/*", "rm -r src/*"],
  ];
  for (const [command, named] of refused) {
    it(`refuses: ${command}`, () => {
      const found = irreversibleCommand(command, repo);
      assert.equal(found?.kind, DISCARD, command);
      assert.equal(found?.named, named);
      assert.match(found?.reason ?? "", /git diff > work\.patch/);
      assert.doesNotMatch(found?.reason ?? "", /stash/);
    });
  }

  it("names the changed files", () => {
    const reason = irreversibleCommand("rm -rf src lib", repo)?.reason ?? "";
    assert.match(reason, /src\/a\.ts/);
    assert.doesNotMatch(reason, /src\/b\.ts/);
  });

  for (const command of [
    "rm -rf docs",
    "rm -rf tmp",
    "rm -rf gone",
    "rm -rf nothing-here",
    "rm src/b.ts",
  ]) {
    it(`allows: ${command}`, () => {
      assert.equal(irreversibleCommand(command, repo), null);
    });
  }

  it("allows a path outside any repository, and reads nothing without a cwd", () => {
    assert.equal(irreversibleCommand("rm -rf build", outside), null);
    assert.equal(irreversibleCommand(`rm -rf '${join(outside, "build")}'`, repo), null);
    assert.equal(irreversibleCommand("rm -rf src"), null);
  });

  it("refuses more paths than it asks about when the work tree has changes, and only then", () => {
    const many = `rm -rf ${Array.from({ length: 16 }, (_, i) => `none${i}`).join(" ")}`;
    assert.equal(irreversibleCommand(many, repo), null);
    const found = irreversibleCommand(`${many} src`, repo);
    assert.equal(found?.kind, DISCARD);
    assert.match(found?.reason ?? "", /17 paths.*first 16/);
    assert.equal(irreversibleCommand(`${many} build`, outside), null);
  });

  it("follows cd into the repository", () => {
    assert.equal(irreversibleCommand(`cd '${repo}' && rm -rf src`, outside)?.kind, DISCARD);
  });

  it("refuses in the gate itself", async () => {
    const verdict = await decideBashGate("rm -rf src", undefined, repo);
    assert.equal(verdict.block, true);
    assert.equal(verdict.refusal, DISCARD);
    assert.match(verdict.reason, /src\/a\.ts/);
  });
});

describe("install gate: other commands that drop uncommitted tracked work", () => {
  // Each passed gate-bash with exit 0 on main 8e8b9c43 (kit-research p2patch-variant-repair-vs-kit).
  const refused: Array<[string, string]> = [
    ["find src -type f -exec rm {} +", "find -exec rm src"],
    ["find src -type f -exec rm -f {} \\;", "find -exec rm src"],
    ["find lib -execdir /bin/rm {} +", "find -exec rm lib"],
    ["git rm -rf src", "git rm -f src"],
    ["git rm -r --force lib", "git rm -f lib"],
    ["git checkout -- src", "git checkout src"],
    ["git checkout HEAD -- lib", "git checkout lib"],
    ["git restore src", "git restore src"],
    ["git restore --worktree src/a.ts", "git restore src/a.ts"],
    ["git -C . restore lib", "git restore lib"],
  ];
  for (const [command, named] of refused) {
    it(`refuses: ${command}`, () => {
      const found = irreversibleCommand(command, repo);
      assert.equal(found?.kind, DISCARD, command);
      assert.equal(found?.named, named);
    });
  }

  for (const command of [
    "git checkout main",
    "git checkout -- docs",
    "git restore --staged src",
    "git restore docs tmp",
    "git rm -r src",
    "git rm -rf --cached src",
    "find src -name '*.ts' -print",
    "find docs -exec rm {} +",
    "find src -delete",
  ]) {
    it(`allows: ${command}`, () => {
      assert.equal(irreversibleCommand(command, repo), null);
    });
  }

  const interpreters = [
    `python3 -c "import shutil; shutil.rmtree('src')"`,
    `node -e "require('fs').rmSync('src',{recursive:true})"`,
    `perl -e 'use File::Path; rmtree("lib")'`,
    `ruby -e 'require "fileutils"; FileUtils.rm_rf("src")'`,
  ];
  for (const command of interpreters) {
    it(`refuses in the gate: ${command}`, async () => {
      const verdict = await decideBashGate(command, undefined, repo);
      assert.equal(verdict.block, true, command);
      assert.equal(verdict.refusal, DISCARD);
    });
  }

  for (const command of [
    `python3 -c "import shutil; shutil.rmtree('docs')"`,
    `node -e "require('fs').rmSync('src/a.ts')"`,
    `python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1])"`,
  ]) {
    it(`allows in the gate: ${command}`, async () => {
      const verdict = await decideBashGate(command, undefined, repo);
      if (verdict.block) assert.notEqual(verdict.refusal, DISCARD, command);
    });
  }
});

describe("install gate rm-dirty: helpers", () => {
  it("reads porcelain -z: changed tracked files only, renames take two entries", () => {
    const out = [
      " M a.ts",
      "M  b.ts",
      "?? c.ts",
      "!! d.ts",
      " D e.ts",
      "D  f.ts",
      "R  g.ts",
      "old.ts",
      "",
    ];
    assert.deepEqual(changedTracked(out.join("\0")), ["a.ts", "b.ts", "g.ts"]);
  });

  it("a directory outside any repository has nothing to protect", () => {
    assert.deepEqual(changedUnder(outside, "build"), []);
    // A path whose own directory does not exist: git calls it invalid, and there is nothing there.
    assert.deepEqual(changedUnder(repo, join(outside, "absent", "x")), []);
  });

  it("reads nothing for unknown directories", () => {
    assert.equal(dirtyRemoval(["src"], [null]), null);
    assert.equal(dirtyRemoval(["src"], undefined), null);
  });
});

describe("install gate interp-remove: literal paths", () => {
  it("reads each language's recursive delete, literals only", () => {
    assert.deepEqual(
      removedPaths("import shutil; shutil.rmtree('a'); shutil.rmtree(p)", "python"),
      ["a"],
    );
    assert.deepEqual(removedPaths("fs.rmSync('a',{recursive:true}); fs.rmSync('b')", "node"), [
      "a",
    ]);
    assert.deepEqual(removedPaths('rmtree("a", "b"); remove_tree("$x")', "perl"), ["a", "b"]);
    assert.deepEqual(removedPaths('FileUtils.rm_r("a"); FileUtils.rm_rf("#{x}")', "ruby"), ["a"]);
  });

  it("hands each path on as one quoted rm -r word", () => {
    assert.deepEqual(
      interpreterRemovals(`python3 -c "import shutil; shutil.rmtree(\\"it's; x\\")"`),
      ["rm -r -- 'it'\\''s; x'"],
    );
  });

  it("still reads other commands find runs, behind a wrapper (find -exec alone is read by the find layer)", () => {
    for (const command of ["sudo find . -exec git push --force origin main \\;"]) {
      assert.ok(irreversibleCommand(command), command);
    }
  });
});
