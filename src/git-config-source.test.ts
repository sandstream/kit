import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { it, type TestContext } from "node:test";
import {
  gitConfigOriginLabel,
  gitConfigValueArgs,
  parseGitConfigValue,
  readGitConfigValue,
} from "./git-config-source.js";
import { resolveHooksDir } from "./hooks.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-C", cwd, ...args], {
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });

function repo(t: TestContext): string {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-git-config-source-")));
  const previous = {
    GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
    GIT_CONFIG_NOSYSTEM: process.env.GIT_CONFIG_NOSYSTEM,
  };
  process.env.GIT_CONFIG_GLOBAL = join(root, "no-global-config");
  process.env.GIT_CONFIG_NOSYSTEM = "1";
  t.after(() => {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    rmTemp(root);
  });
  git(root, "init", "-q", "--template=");
  return root;
}

it("parses one selected record without changing the value or inventing a file", () => {
  assert.deepEqual(parseGitConfigValue("file:.git/config\0  first\nsecond  \0"), {
    value: "  first\nsecond  ",
    originFile: ".git/config",
  });
  assert.deepEqual(parseGitConfigValue("command line:\0\0"), { value: "" });
  assert.equal(parseGitConfigValue("file:.git/config\0missing end"), undefined);
});

it("labels the winning included file, and uses Git's checkout root for nested callers", (t) => {
  const root = repo(t);
  const included = join(root, "settings with space.gitconfig");
  git(root, "config", "--local", "kit.fixture", "first");
  git(root, "config", "--file", included, "kit.fixture", "selected");
  git(root, "config", "--local", "include.path", included);
  const observed = readGitConfigValue(root, "kit.fixture");
  assert.equal(observed?.value, "selected");
  assert.equal(gitConfigOriginLabel(root, observed?.originFile), "settings with space.gitconfig");

  const nested = join(root, "nested");
  mkdirSync(nested);
  git(root, "config", "--local", "kit.other-fixture", "top-level");
  const fromNested = readGitConfigValue(nested, "kit.other-fixture");
  assert.equal(fromNested?.value, "top-level");
  assert.equal(gitConfigOriginLabel(nested, fromNested?.originFile), undefined);
  const fromCommand = parseGitConfigValue(
    git(root, "-c", "kit.fixture=inline", ...gitConfigValueArgs("kit.fixture")),
  );
  assert.deepEqual(fromCommand, { value: "inline" });
});

it("honors the actual linked worktree hook directory without labelling its sibling config", (t) => {
  const root = repo(t);
  const emptyHooks = join(root, "empty-hooks");
  mkdirSync(emptyHooks);
  const linked = join(root, "linked");
  git(
    root,
    "-c",
    `core.hooksPath=${emptyHooks}`,
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.test",
    "commit",
    "--allow-empty",
    "-qm",
    "fixture",
  );
  git(
    root,
    "-c",
    `core.hooksPath=${emptyHooks}`,
    "worktree",
    "add",
    "-qb",
    "linked-fixture",
    linked,
  );
  assert.equal(resolve(resolveHooksDir(".git", linked)), resolve(root, ".git", "hooks"));
  git(root, "config", "--local", "core.hooksPath", ".local-hooks");
  assert.equal(resolveHooksDir(".git", linked), resolve(linked, ".local-hooks"));
  const observed = readGitConfigValue(linked, "core.hooksPath");
  assert.equal(observed?.value, ".local-hooks");
  assert.ok(observed?.originFile);
  assert.equal(gitConfigOriginLabel(linked, observed.originFile), undefined);
});
