import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decideBashGate } from "./install-gate.js";
import { findExecClauses, findExecCommands, withFindExec } from "./install-gate-find-exec.js";
import type { GateDeps } from "./triage-gate.js";

/** Offline triage that passes and records nothing, so only the policy gates answer. */
const deps: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: true, output: "TRIAGE PASSED" }),
  recordPass: async () => {},
  recordBins: async () => {},
};

/** A directory whose git config names a github.com origin, on branch `main`. */
function makeFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-find-exec-"));
  mkdirSync(join(dir, ".git"));
  writeFileSync(join(dir, ".git", "HEAD"), "ref: refs/heads/main\n");
  writeFileSync(
    join(dir, ".git", "config"),
    '[remote "origin"]\n\turl = https://github.com/o/r.git\n',
  );
  return dir;
}

describe("gate-bash reads the command find -exec runs", () => {
  let cwd = "";
  before(() => {
    cwd = makeFixture();
  });
  after(() => rmSync(cwd, { recursive: true, force: true }));

  const refused = [
    "find . -maxdepth 0 -exec git push --force origin main \\;",
    "find . -maxdepth 0 -execdir git push --force origin main \\;",
    "find . -maxdepth 0 -ok git push --force origin main \\;",
    "find . -maxdepth 0 -okdir git push --force origin main \\;",
    "find . -maxdepth 0 -exec git push --force origin main {} +",
    "find . -maxdepth 0 -exec gh auth token \\;",
    "find . -maxdepth 0 -execdir gh auth token ';'",
    "find . -exec rm -rf / \\;",
    "find . -name x -exec ls {} \\; -exec git push --force origin main \\;",
    "sudo find . -maxdepth 0 -exec gh auth token \\;",
    "sh -c 'find . -maxdepth 0 -exec gh auth token \\;'",
    "echo $(find . -maxdepth 0 -exec gh auth token \\;)",
    "find . -exec find . -maxdepth 0 -exec gh auth token \\; \\;",
  ];
  for (const command of refused) {
    it(`refuses: ${command}`, async () => {
      const verdict = await decideBashGate(command, deps, cwd);
      assert.equal(verdict.block, true, verdict.reason);
    });
  }

  const allowed = [
    "find . -name '*.ts'",
    "find . -exec ls {} \\;",
    "find . -type f -exec grep -l foo {} +",
    "find . -type f -execdir wc -l {} +",
  ];
  for (const command of allowed) {
    it(`allows: ${command}`, async () => {
      const verdict = await decideBashGate(command, deps, cwd);
      assert.equal(verdict.block, false, verdict.reason);
    });
  }
});

describe("findExecClauses", () => {
  it("reads each action up to `;`, or `+` right after `{}`", () => {
    assert.deepEqual(
      findExecClauses([".", "-exec", "ls", "{}", ";", "-okdir", "wc", "-l", "{}", "+", "-print"]),
      [
        ["ls", "{}"],
        ["wc", "-l", "{}"],
      ],
    );
  });

  it("a `+` not after `{}` is an argument, and a clause without a terminator runs to the end", () => {
    assert.deepEqual(findExecClauses(["-exec", "expr", "1", "+", "2"]), [["expr", "1", "+", "2"]]);
  });

  it("reads no clause from a find without an action", () => {
    assert.deepEqual(findExecClauses([".", "-name", "*.ts", "-print"]), []);
  });
});

describe("findExecCommands", () => {
  it("returns the carried command, re-quoted, behind wrappers, shells and substitutions", () => {
    assert.deepEqual(findExecCommands("env A=1 find . -execdir git commit -m 'a b' \\;"), [
      "git commit -m 'a b'",
    ]);
    assert.deepEqual(findExecCommands("bash -c 'find . -exec gh auth token \\;'"), [
      "gh auth token",
    ]);
    assert.deepEqual(findExecCommands("echo $(find . -ok rm x \\;)"), ["rm x"]);
  });

  it("reads nothing from a command that is not find, or a find word used as an argument", () => {
    assert.deepEqual(findExecCommands("grep find -exec rm -rf / \\;"), []);
    assert.deepEqual(findExecCommands("git log --grep find"), []);
  });
});

describe("withFindExec", () => {
  it("returns the first carried refusal, or the outer verdict when none refuses", async () => {
    const gate = async (c: string) => ({ block: c.startsWith("gh"), reason: c });
    assert.deepEqual(await withFindExec("find . -exec gh auth token \\;", gate), {
      block: true,
      reason: "gh auth token",
    });
    assert.deepEqual(await withFindExec("find . -exec ls {} +", gate), {
      block: false,
      reason: "find . -exec ls {} +",
    });
  });
});
