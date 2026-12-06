/**
 * `kit check`'s one-line summary and `kit check --json` count the same rows (kit-research#297,
 * A4). The summary used to leave out hooks, lock files and tests, so on a project whose only
 * failure was a git hook it printed "no checks applied here" while `--json` reported the failure.
 * Driven through the compiled CLI, offline: the categories run here read only the fixture.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = resolve(import.meta.dirname, "cli.js");

/** A git repository declaring a pre-commit hook that is not installed, and a tool. */
function fixture(root: string, tools: boolean): string {
  const dir = join(root, tools ? "with-tools" : "hook-only");
  mkdirSync(join(dir, ".git", "hooks"), { recursive: true });
  const toolTable = tools ? '\n[tools]\nnode = ">=18"\n' : "";
  writeFileSync(
    join(dir, ".kit.toml"),
    `version = 1\n\n[hooks]\npre-commit = ["npm run lint"]\n${toolTable}`,
  );
  writeFileSync(join(dir, "package.json"), '{"name":"fx","version":"1.0.0","private":true}\n');
  return dir;
}

function kitCheck(dir: string, home: string, args: string[]): string {
  const r = spawnSync(process.execPath, [CLI, "check", ...args], {
    cwd: dir,
    encoding: "utf-8",
    env: {
      ...process.env,
      CI: "true",
      HOME: home,
      USERPROFILE: home,
      KIT_NO_DOWNLOAD: "1",
      KIT_NO_HINTS: "1",
      KIT_HIDE_HOOK_SKIP_BANNER: "1",
      KIT_IDENTITY_DIR: join(home, ".kit"),
      KIT_MEMORY_DIR: join(home, ".kit", "memory"),
    },
    timeout: 120_000,
  });
  return (r.stdout ?? "").replace(/\x1b\[[0-9;]*m/g, "");
}

describe("kit check summary line counts what --json counts (compiled CLI)", () => {
  it("a failing hook row alone shows as one row that did not pass", { timeout: 120_000 }, (t) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-summary-hook-")));
    t.after(() => rmTemp(root));
    const text = kitCheck(fixture(root, false), root, ["--category", "hooks"]);
    assert.doesNotMatch(text, /no checks applied here/, text);
    assert.match(text, /0\/1 passed {2}· {2}1 setup gap\b/, text);
  });

  it("passed, total and could-not-run equal the --json summary", { timeout: 240_000 }, (t) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-summary-parity-")));
    t.after(() => rmTemp(root));
    const dir = fixture(root, true);
    const args = ["--category", "hooks,tools,locks,tests,skills,secrets"];
    const json = JSON.parse(kitCheck(dir, root, [...args, "--json"])) as {
      summary: { passed: number; failed: number; warnings: number; skipped: number };
    };
    const { passed, failed, warnings, skipped } = json.summary;
    assert.ok(failed + warnings > 0, "the fixture has a failing hook row");
    const text = kitCheck(dir, root, args);
    const m = /(\d+)\/(\d+) passed/.exec(text);
    assert.ok(m, text);
    assert.deepEqual([Number(m[1]), Number(m[2])], [passed, passed + failed + warnings + skipped]);
    if (skipped > 0) assert.match(text, new RegExp(`${skipped} could not run`), text);
    else assert.doesNotMatch(text, /could not run/, text);
  });
});
