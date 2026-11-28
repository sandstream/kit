import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { observeTargetGitDetector } from "./git-detector-evidence.js";
import { installHooks } from "./hooks.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function git(cwd: string, ...args: string[]): void {
  execFileSync("git", args, { cwd, stdio: "pipe", timeout: 5_000 });
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-target-git-detector-"));
  const cwd = join(root, "repo");
  mkdirSync(cwd);
  const gitVariables = () => Object.keys(process.env).filter((key) => /^GIT_/i.test(key));
  const previous = Object.fromEntries(gitVariables().map((key) => [key, process.env[key]]));
  for (const key of gitVariables()) delete process.env[key];
  Object.assign(process.env, {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: join(root, "absent-gitconfig"),
    GIT_CONFIG_COUNT: "0",
    GIT_ALLOW_PROTOCOL: "",
    GIT_TERMINAL_PROMPT: "0",
  });
  t.after(() => {
    for (const key of gitVariables()) delete process.env[key];
    Object.assign(process.env, previous);
    return rmTemp(root);
  });
  return { root, cwd, init: () => git(cwd, "init", "-q", "--template=") };
}

it("distinguishes a checkout without a detector from a location outside Git", async (t) => {
  const { cwd, init } = fixture(t);
  assert.deepEqual(await observeTargetGitDetector(cwd), { status: "not-applicable" });
  init();
  assert.deepEqual(await observeTargetGitDetector(cwd), {
    status: "missing",
    sources: [{ hook: "pre-commit" }, { hook: "post-commit" }],
  });
  const subdir = join(cwd, "nested");
  mkdirSync(subdir);
  assert.deepEqual(await observeTargetGitDetector(subdir), { status: "unverified" });
});

it("recognizes exact Kit detectors in the effective relative hook directory", async (t) => {
  const { cwd, init } = fixture(t);
  init();
  await installHooks({}, ".git", cwd);
  const configured = await observeTargetGitDetector(cwd);
  assert.deepEqual(configured, {
    status: "configured",
    sources: [
      { hook: "pre-commit", file: ".git/hooks/pre-commit" },
      { hook: "post-commit", file: ".git/hooks/post-commit" },
    ],
  });

  git(cwd, "config", "--local", "core.hooksPath", "actual hooks");
  assert.equal((await observeTargetGitDetector(cwd)).status, "missing");
  await installHooks({ "pre-commit": ["kit security scan-staged"] }, ".git", cwd);
  assert.deepEqual(await observeTargetGitDetector(cwd), {
    status: "configured",
    sources: [
      { hook: "pre-commit", file: "actual hooks/pre-commit" },
      { hook: "post-commit", file: "actual hooks/post-commit" },
    ],
  });
});

it("attributes external effective detectors without revealing their absolute paths", async (t) => {
  const { root, cwd, init } = fixture(t);
  init();
  const external = join(root, "external-hooks");
  git(cwd, "config", "--local", "core.hooksPath", external);
  await installHooks({}, ".git", cwd);
  assert.deepEqual(await observeTargetGitDetector(cwd), {
    status: "configured",
    sources: [{ hook: "pre-commit" }, { hook: "post-commit" }],
  });
});

it("uses effective shared hooks from a linked worktree", async (t) => {
  const { root, cwd, init } = fixture(t);
  init();
  git(
    cwd,
    "-c",
    "user.name=Kit fixture",
    "-c",
    "user.email=fixture@kit.local",
    "commit",
    "--allow-empty",
    "-qm",
    "fixture",
  );
  const linked = join(root, "linked");
  git(cwd, "worktree", "add", "-q", "--detach", linked);
  await installHooks({}, ".git", cwd);
  assert.deepEqual(await observeTargetGitDetector(linked), {
    status: "configured",
    sources: [{ hook: "pre-commit" }, { hook: "post-commit" }],
  });
});

it("keeps a hook with only the Kit marker unverified", async (t) => {
  const { cwd, init } = fixture(t);
  init();
  await installHooks({}, ".git", cwd);
  const post = join(cwd, ".git", "hooks", "post-commit");
  const inert = "#!/bin/sh\n# KIT_HOOK_SENTINEL\nexit 0\n";
  writeFileSync(post, inert);
  assert.deepEqual(await observeTargetGitDetector(cwd), {
    status: "unverified",
    sources: [{ hook: "post-commit", file: ".git/hooks/post-commit" }],
  });
  assert.equal(readFileSync(post, "utf8"), inert);
});

it("treats a generated hook without its executable mode as missing on POSIX", async (t) => {
  if (process.platform === "win32") return t.skip("Git on Windows has no POSIX executable bit");
  const { cwd, init } = fixture(t);
  init();
  await installHooks({}, ".git", cwd);
  chmodSync(join(cwd, ".git", "hooks", "pre-commit"), 0o644);
  assert.deepEqual(await observeTargetGitDetector(cwd), {
    status: "missing",
    sources: [{ hook: "pre-commit", file: ".git/hooks/pre-commit" }],
  });
});
