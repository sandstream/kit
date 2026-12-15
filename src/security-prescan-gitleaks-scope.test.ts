import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join } from "node:path";
import { it, type TestContext } from "node:test";
import { prepareGitleaksComparison } from "./security-prescan-gitleaks-scope.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

function fixtureEnvironment(home: string, path: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: path,
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: join(home, "absent-config"),
    GIT_ATTR_NOSYSTEM: "1",
  };
  for (const name of Object.keys(env)) {
    if (
      (name.toUpperCase() === "PATH" && name !== "PATH") ||
      (/^(?:GIT_|GITLEAKS_)/i.test(name) &&
        !["GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_ATTR_NOSYSTEM"].includes(name))
    )
      Reflect.deleteProperty(env, name);
  }
  return env;
}

function fixture(t: TestContext) {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-gitleaks-witness-")));
  t.after(() => rmSync(base, { recursive: true, force: true, maxRetries: 3 }));
  const repo = join(base, "repo");
  const home = join(base, "home");
  const silentHooks = join(base, "no-hooks");
  const binary = join(base, "fixture-bin");
  const gitDir = join(base, "git-bin");
  const gitName = process.platform === "win32" ? "git.exe" : "git";
  const gitFile = join(gitDir, gitName);
  for (const path of [repo, home, silentHooks, gitDir]) mkdirSync(path);
  writeFileSync(binary, "inert scanner identity fixture");
  writeFileSync(gitFile, "inert Git identity fixture", { mode: 0o700 });
  const path = (process.env.PATH ?? process.env.Path ?? "")
    .split(delimiter)
    .filter(isAbsolute)
    .join(delimiter);
  const env = fixtureEnvironment(home, path);
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: repo, env, encoding: "utf-8" }).trim();
  const commit = () => {
    git(
      "-c",
      `core.hooksPath=${silentHooks}`,
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "-c",
      "commit.gpgsign=false",
      "commit",
      "--allow-empty",
      "-qm",
      "Fixture commit",
    );
    return git("rev-parse", "HEAD");
  };
  git("init", "-q", "--template=");
  const initial = commit();
  let warnGit = false;
  const execute: typeof execFileNoThrow = async (command, args, options) => {
    if (command === binary)
      return { ok: true, exitCode: 0, stdout: "gitleaks version 8.30.1\n", stderr: "" };
    assert.equal(basename(command).toLowerCase(), gitName);
    assert.ok(isAbsolute(command));
    const result =
      command === gitFile
        ? await execFileNoThrow("git", args, {
            ...options,
            env: { ...options?.env, PATH: path },
          })
        : await execFileNoThrow(command, args, options);
    return warnGit && args.includes("--version")
      ? { ...result, stderr: "Fixture Git warning" }
      : result;
  };
  const prepare = (name: string, overrides?: NodeJS.ProcessEnv) => {
    const workspace = join(base, name);
    mkdirSync(workspace);
    return prepareGitleaksComparison(
      { repo, workspace, binary, env: overrides ? { ...env, ...overrides } : env },
      execute,
    );
  };
  return {
    repo,
    binary,
    initial,
    commit,
    prepare,
    env,
    git,
    gitDir,
    gitFile,
    warn: () => (warnGit = true),
  };
}

it("binds immutable explicit tips and splits local scope from changing history", async (t) => {
  const f = fixture(t);
  const first = await f.prepare("first");
  assert.ok(first);
  assert.match(first.witness.scope, /^[a-f0-9]{64}$/);
  assert.match(first.witness.history, /^[a-f0-9]{64}$/);
  assert.ok(first.args.some((arg) => arg.includes(f.initial)));
  assert.equal(await first.confirm(), true);
  f.env.GITLEAKS_CONFIG = "fixture-config.toml";
  assert.equal(await first.confirm(), false);
  delete f.env.GITLEAKS_CONFIG;
  const next = f.commit();
  assert.notEqual(next, f.initial);
  assert.ok(first.args.every((arg) => !arg.includes(next)));
  assert.equal(await first.confirm(), false);
  const second = await f.prepare("second");
  assert.ok(second);
  assert.equal(second.witness.scope, first.witness.scope);
  assert.notEqual(second.witness.history, first.witness.history);
});

it("withholds comparison from custom policy, external lookup and incomplete history", async (t) => {
  const f = fixture(t);
  assert.equal(
    await f.prepare("custom-env", { GITLEAKS_CONFIG: "fixture-config.toml" }),
    undefined,
  );
  assert.equal(
    await f.prepare("alternate-env", { GIT_OBJECT_DIRECTORY: "fixture-objects" }),
    undefined,
  );
  for (const rel of [
    ".gitleaks.toml",
    ".gitleaksignore",
    ".gitattributes",
    ".git/shallow",
    ".git/objects/info/alternates",
  ]) {
    const flag = join(f.repo, rel);
    mkdirSync(dirname(flag), { recursive: true });
    writeFileSync(flag, "");
    assert.equal(await f.prepare(`policy-${rel.replace(/[^a-z]/gi, "")}`), undefined, rel);
    rmSync(flag);
  }
});

it("withholds comparison from local Git policy and replace refs", async (t) => {
  const f = fixture(t);
  f.git("config", "core.fsmonitor", "false");
  assert.equal(await f.prepare("config"), undefined);
  f.git("config", "--unset", "core.fsmonitor");
  const next = f.commit();
  f.git("update-ref", `refs/replace/${f.initial}`, next);
  assert.equal(await f.prepare("replacement"), undefined);
});

it("keeps a credential helper outside the local-only comparison policy", async (t) => {
  const f = fixture(t);
  const clean = await f.prepare("clean");
  assert.ok(clean);
  f.git("config", "credential.helper", "");
  const configured = await f.prepare("configured");
  assert.ok(configured);
  assert.deepEqual(configured.witness, clean.witness);
});

it("binds the native Git lookup and executable bytes, and refuses Git warnings", async (t) => {
  const f = fixture(t);
  const path = { PATH: [f.gitDir, f.env.PATH].join(delimiter) };
  const prepared = await f.prepare("bounded", path);
  assert.ok(prepared);
  assert.equal(prepared.env.PATH, f.gitDir);
  assert.equal(await prepared.confirm(), true);
  writeFileSync(f.gitFile, "changed inert Git identity fixture");
  assert.equal(await prepared.confirm(), false);
  f.warn();
  assert.equal(await f.prepare("git-warnings"), undefined);
});
