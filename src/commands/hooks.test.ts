import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm, readdir, readFile } from "node:fs/promises";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const exec = promisify(execFile);
const moduleRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const adjacentCli = resolve(moduleRoot, "cli.js");
const CLI_PATH = existsSync(adjacentCli) ? adjacentCli : resolve(moduleRoot, "../dist/cli.js");

// `kit hooks uninstall` — the wire for `uninstallHooks`, which was exported and called by
// nothing (self-audit rule 15) since hooks shipped: kit could install git hooks and had no
// way to remove them. Driven end-to-end through a real temp git repo, because the defect
// that matters here is not in the function — it is in WHICH hook names the command passes
// it, and only the filesystem can settle that.

interface Run {
  exitCode: number;
  stdout: string;
  stderr: string;
}

// `kit hooks install` / `kit hooks add` refresh the machine-wide ~/.kit/bin/kit: with the real HOME
// they repointed the developer's wrapper at the checkout running the suite. Each run gets its own home.
const home = mkdtempSync(join(tmpdir(), "kit-hooks-home-"));
after(() => rmSync(home, { recursive: true, force: true }));

async function kit(args: string[], cwd: string): Promise<Run> {
  try {
    const { stdout, stderr } = await exec(process.execPath, [CLI_PATH, ...args], {
      cwd,
      env: { ...process.env, HOME: home, USERPROFILE: home, KIT_HIDE_HOOK_SKIP_BANNER: "1" },
      timeout: 30_000,
    });
    return { exitCode: 0, stdout: stdout ?? "", stderr: stderr ?? "" };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return { exitCode: e.code ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

/** Hook files git itself would run — `.sample` files are inert templates. */
async function liveHooks(repo: string): Promise<string[]> {
  const dir = join(repo, ".git", "hooks");
  if (!existsSync(dir)) return [];
  return (await readdir(dir)).filter((f) => !f.endsWith(".sample")).sort();
}

describe("kit hooks uninstall", () => {
  let repo: string;

  before(async () => {
    repo = await mkdtemp(join(tmpdir(), "kit-hooks-uninstall-"));
    await exec("git", ["init", "-q", "."], { cwd: repo });
    await writeFile(join(repo, ".kit.toml"), '[hooks]\npre-commit = ["echo hi"]\n', "utf-8");
  });

  after(async () => {
    await rm(repo, { recursive: true, force: true });
  });

  it("install writes the configured hook AND the bypass-detector pair", async () => {
    // Establishes the precondition the uninstall has to undo. `post-commit` is not in
    // `.kit.toml` — it comes from the sentinel pair — which is exactly why uninstalling
    // only the configured names is wrong.
    const r = await kit(["hooks", "install"], repo);
    assert.equal(r.exitCode, 0, r.stderr);
    assert.deepEqual(await liveHooks(repo), ["post-commit", "pre-commit"]);
  });

  it("removes every hook it installed, including the post-commit detector", async () => {
    // The bug this pins: leaving `post-commit` behind with the pre-commit sentinel
    // writer gone makes it report EVERY later commit as "bypassed pre-commit
    // (sentinel-missing)" — a permanent false alarm from a hook the operator asked to
    // have removed.
    const r = await kit(["hooks", "uninstall"], repo);
    assert.equal(r.exitCode, 0, r.stderr);
    assert.deepEqual(await liveHooks(repo), [], "no live hook may survive an uninstall");
  });

  it("reports what it removed, not the internal 'installed' action name", async () => {
    // `uninstallHooks` reuses action:"installed" to mean "removed". The operator must
    // never see that quirk.
    await kit(["hooks", "install"], repo);
    const r = await kit(["hooks", "uninstall"], repo);
    assert.match(r.stdout, /pre-commit/);
    assert.match(r.stdout, /removed/);
    assert.equal(/\binstalled\b/.test(r.stdout), false, "must not say 'installed' on removal");
  });

  it("says enforcement is now off, so the state change is not silent", async () => {
    await kit(["hooks", "install"], repo);
    const r = await kit(["hooks", "uninstall"], repo);
    assert.match(r.stdout, /Enforcement is now off/i);
  });

  it("is idempotent — a second uninstall skips and still succeeds", async () => {
    const r = await kit(["hooks", "uninstall"], repo);
    assert.equal(r.exitCode, 0, r.stderr);
    assert.match(r.stdout, /skipped/);
  });

  it("install after uninstall restores both hooks — the cycle is reversible", async () => {
    const r = await kit(["hooks", "install"], repo);
    assert.equal(r.exitCode, 0, r.stderr);
    assert.deepEqual(await liveHooks(repo), ["post-commit", "pre-commit"]);
  });

  it("lists uninstall in the usage line for an unknown subcommand", async () => {
    // A capability nobody can discover is barely wired at all.
    const r = await kit(["hooks", "totally-not-a-subcommand"], repo);
    assert.equal(r.exitCode, 1);
    assert.match(r.stderr, /uninstall/);
  });

  it("reports no hooks configured rather than failing when .kit.toml has none", async () => {
    const bare = await mkdtemp(join(tmpdir(), "kit-hooks-bare-"));
    try {
      await exec("git", ["init", "-q", "."], { cwd: bare });
      await writeFile(join(bare, ".kit.toml"), '[tools]\nnode = "22"\n', "utf-8");
      const r = await kit(["hooks", "uninstall"], bare);
      assert.equal(r.exitCode, 0, r.stderr);
      assert.match(r.stdout, /No hooks configured/i);
    } finally {
      await rm(bare, { recursive: true, force: true });
    }
  });

  it("hooks install explains the config path and points to built-in hooks", async () => {
    const bare = await mkdtemp(join(tmpdir(), "kit-hooks-bare-"));
    try {
      await exec("git", ["init", "-q", "."], { cwd: bare });
      await writeFile(join(bare, ".kit.toml"), '[tools]\nnode = "22"\n', "utf-8");
      const r = await kit(["hooks", "install"], bare);
      assert.equal(r.exitCode, 0, r.stderr);
      assert.match(r.stdout, /No \[hooks\] section configured/);
      assert.match(r.stdout, /kit hooks install.*only installs hooks declared/);
      assert.match(r.stdout, /kit hooks add <name>/);
      assert.match(r.stdout, /secret-scan/);
      assert.match(r.stdout, /post-pull-audit/);
      assert.match(r.stdout, /context-check/);
    } finally {
      await rm(bare, { recursive: true, force: true });
    }
  });
});

describe("kit hooks add over an externally managed hook", () => {
  let repo: string;
  const EXTERNAL = "#!/bin/sh\n# husky-style, not generated by kit\nlint-staged-run\n";

  before(async () => {
    repo = await mkdtemp(join(tmpdir(), "kit-hooks-add-external-"));
    await exec("git", ["init", "-q", "."], { cwd: repo });
    await writeFile(join(repo, ".kit.toml"), "version = 1\n", "utf-8");
    await writeFile(join(repo, ".git", "hooks", "pre-commit"), EXTERNAL, { mode: 0o755 });
  });

  after(async () => {
    await rm(repo, { recursive: true, force: true });
  });

  it("does not claim it will overwrite, and does not report a gate it did not install (BH-10)", async () => {
    const r = await kit(["hooks", "add", "secret-scan"], repo);
    const out = stripAnsi(r.stdout + r.stderr);
    assert.equal(
      await readFile(join(repo, ".git", "hooks", "pre-commit"), "utf-8"),
      EXTERNAL,
      "an external hook is never rewritten",
    );
    assert.doesNotMatch(out, /will overwrite/i, "the warning must match what happens");
    assert.doesNotMatch(out, /should be blocked/i, "no test recipe for a gate that is not there");
    assert.doesNotMatch(out, /✓ pre-commit\s+skipped/, "a skipped hook is not a success mark");
    assert.match(out, /kit security scan-staged/, "names the line to add to the hook");
    assert.notEqual(r.exitCode, 0, "the secret-scan gate was not installed");
  });
});

function stripAnsi(text: string): string {
  return text.replace(new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g"), "");
}
