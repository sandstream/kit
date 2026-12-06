/**
 * `kit agent-config`'s summary names the floor that holds when git hooks do not fire.
 *
 * It said "The agent-agnostic enforcement floor is git hooks". kit-research `pogon-vs-kit` measured
 * pogon's publisher commit with `git commit --no-verify` and push with `HUSKY=0 LEFTHOOK=0 git push
 * --no-verify` outside the agent: both exit 0 past kit's pre-commit hook, so no hook is a floor
 * there, and CI's `kit check --category security` is. Run through the compiled CLI, in a temporary
 * project and HOME.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

describe("kit agent-config: the enforcement floor line", () => {
  it("says git hooks hold only for commits that run them, and names CI as the floor", (t) => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-agent-floor-")));
    t.after(() => rmTemp(dir));
    const root = join(dir, "p");
    const home = join(dir, "h");
    mkdirSync(root, { recursive: true });
    mkdirSync(home, { recursive: true });
    spawnSync("git", ["init", "-q", root]);
    writeFileSync(join(root, "CLAUDE.md"), "# project\n");
    const r = spawnSync(process.execPath, [CLI, "agent-config", "--non-interactive"], {
      cwd: root,
      encoding: "utf-8",
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        CODEX_HOME: "",
        NO_COLOR: "1",
        KIT_NO_UPDATE_CHECK: "1",
        KIT_AUDIT_ANCHOR: "0",
      },
      timeout: 120_000,
    });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const line = r.stdout.split("\n").find((l) => l.includes("agent-agnostic floor")) ?? "";
    assert.doesNotMatch(r.stdout, /The agent-agnostic enforcement floor is git hooks/);
    assert.match(line, /Git hooks \(kit hooks\) are the agent-agnostic floor only for commits/);
    assert.match(line, /--no-verify or HUSKY=0 skips them/);
    assert.match(line, /CI's kit check --category security is the floor/);
  });
});
