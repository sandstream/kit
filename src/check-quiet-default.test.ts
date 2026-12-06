/**
 * `kit check`'s default human report (kit-research `human-needs-genie-needs-vs-kit`, A5 and Plan 6):
 * the summary first, then failures, then warnings; passing rows hidden and skips counted on one
 * line unless `--verbose`. `--json` does not change. Driven through the compiled CLI, offline: the
 * categories run here read only the fixture.
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = resolve(import.meta.dirname, "cli.js");
const CATEGORIES = ["--category", "hooks,tests,secrets"];

/**
 * A git repository with a hook that is not installed (fail), a config-sourced secret (pass, on
 * every platform: a tool row such as node reads "not installed" on the Windows runners) and no
 * sources (skip).
 */
function fixture(root: string): string {
  const dir = join(root, "repo");
  mkdirSync(join(dir, ".git", "hooks"), { recursive: true });
  writeFileSync(
    join(dir, ".kit.toml"),
    'version = 1\n\n[hooks]\npre-commit = ["npm run lint"]\n\n[secrets]\nstore = "env"\n\n[secrets.keys]\nAPP_NAME = { source = "config", value = "my-app" }\n',
  );
  writeFileSync(join(dir, "package.json"), '{"name":"fx","version":"1.0.0","private":true}\n');
  return dir;
}

function kitCheck(dir: string, home: string, args: string[]): { stdout: string; status: number } {
  const r = spawnSync(process.execPath, [CLI, "check", ...CATEGORIES, ...args], {
    cwd: dir,
    encoding: "utf-8",
    env: {
      ...process.env,
      CI: "true",
      HOME: home,
      USERPROFILE: home,
      KIT_NO_DOWNLOAD: "1",
      KIT_NO_HINTS: "1",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_HIDE_HOOK_SKIP_BANNER: "1",
      KIT_IDENTITY_DIR: join(home, ".kit"),
      KIT_MEMORY_DIR: join(home, ".kit", "memory"),
    },
    timeout: 120_000,
  });
  return { stdout: r.stdout ?? "", status: r.status ?? -1 };
}

const plain = (s: string): string => s.replace(/\x1b\[[0-9;]*m/g, "");

describe("kit check default report (compiled CLI)", { timeout: 300_000 }, () => {
  let root: string;
  let dir: string;
  let quiet: { stdout: string; status: number };
  let verbose: { stdout: string; status: number };
  before(() => {
    root = realpathSync(mkdtempSync(join(tmpdir(), "kit-check-quiet-")));
    dir = fixture(root);
    quiet = kitCheck(dir, root, []);
    verbose = kitCheck(dir, root, ["--verbose"]);
  });
  after(() => rmTemp(root));

  it("prints the summary line before the failing rows", () => {
    const text = plain(quiet.stdout);
    const summary = text.search(/\d+\/\d+ passed/);
    const failures = text.indexOf("Failures (");
    assert.ok(summary >= 0, text);
    assert.ok(failures > summary, `summary must come first:\n${text}`);
    assert.match(text, /Failures \(1\)\n {2}✗ Git Hooks {2}pre-commit {2}not installed/, text);
  });

  it("hides passing rows by default and shows them with --verbose", () => {
    const passRow = /✓ APP_NAME\b/;
    assert.doesNotMatch(plain(quiet.stdout), /APP_NAME/, quiet.stdout);
    assert.match(plain(verbose.stdout), passRow, verbose.stdout);
    // --verbose keeps the old layout: every table, then the summary.
    const text = plain(verbose.stdout);
    assert.ok(text.indexOf("Git Hooks") < text.search(/\d+\/\d+ passed/), text);
  });

  it("counts the skips on one line instead of listing them", () => {
    const text = plain(quiet.stdout);
    assert.match(text, /\d+ checks? could not run here — `kit check --verbose` lists them/, text);
    assert.doesNotMatch(text, /unit-test coverage/, "a skipped row is not printed by default");
    assert.match(plain(verbose.stdout), /unit-test coverage/);
  });

  it("keeps the exit code", () => {
    assert.equal(quiet.status, 1, "the hook is not installed, so the check fails");
    assert.equal(verbose.status, quiet.status);
  });

  it("--json is the same document with or without --verbose", () => {
    const a = kitCheck(dir, root, ["--json"]);
    const b = kitCheck(dir, root, ["--json", "--verbose"]);
    assert.equal(b.stdout, a.stdout);
    assert.equal(b.status, a.status);
    const doc = JSON.parse(a.stdout) as Record<string, unknown>;
    assert.deepEqual(Object.keys(doc), ["ok", "checks", "summary", "scope"]);
    assert.doesNotMatch(a.stdout, /Failures \(|could not run here/);
  });
});
