import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { notRunReason } from "./prove-fix-not-run.js";
import { proveFix } from "./prove-fix.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const failed = (stdout: string, more: Partial<ExecResult> = {}): ExecResult => ({
  stdout,
  stderr: "",
  exitCode: 1,
  ok: false,
  ...more,
});

describe("notRunReason", () => {
  const NOT_RUN: Record<string, ExecResult> = {
    timeout: failed("", { timedOut: true, noNumericExitStatus: true }),
    "missing program": failed("", { didNotStart: true, spawnErrorCode: "ENOENT" }),
    "stopped by a signal": failed("", { noNumericExitStatus: true }),
    "shell: command not found": failed("", { exitCode: 127 }),
    "node: missing module": failed("Error [ERR_MODULE_NOT_FOUND]: Cannot find module '/r/tax.mjs'"),
    "node: missing export": failed("does not provide an export named 'extra'"),
    "node: missing test file": failed("Could not find '/r/dist/a.test.mjs'"),
    "jest: missing module": failed("Cannot find module './tax' from 'a.test.js'"),
    "pytest: missing module": failed("E   ModuleNotFoundError: No module named 'tax'"),
    "pytest: missing name": failed("ImportError: cannot import name 'tax' from 'shop'"),
    "go: build failed": failed("FAIL\texample.invalid/shop [build failed]"),
    "cargo: build failed": failed('error: could not compile `shop` (test "tax")'),
    "tsc: type error": failed("src/a.test.ts(3,10): error TS2305: Module has no exported member"),
    "sh: missing script": failed("sh: 0: cannot open t.sh: No such file", { exitCode: 2 }),
    "cmd: missing program": failed("'x' is not recognized as an internal or external command,"),
  };
  for (const [name, run] of Object.entries(NOT_RUN)) {
    it(`says why nothing ran: ${name}`, () => assert.ok(notRunReason(run)));
  }

  const RAN: Record<string, ExecResult> = {
    "node assertion": failed("AssertionError [ERR_ASSERTION]: 1 !== 1.5"),
    "an error in the buggy code": failed("TypeError: Cannot read properties of undefined"),
    "pytest assertion": failed("E   assert 1 == 2\nFAILED test_shop.py::test_tax"),
    "go assertion": failed("--- FAIL: TestTax (0.00s)\nFAIL"),
    "rust assertion": failed("thread 'tax' panicked at src/lib.rs:9:5"),
    "one file ran and another could not load": failed(
      "AssertionError [ERR_ASSERTION]: 1 !== 2\nCannot find module './tax'",
    ),
  };
  for (const [name, run] of Object.entries(RAN)) {
    it(`takes a failed test as a failed test: ${name}`, () =>
      assert.equal(notRunReason(run), null));
  }

  it("has nothing to say about a pass", () => {
    assert.equal(notRunReason({ stdout: "", stderr: "", exitCode: 0, ok: true }), null);
  });
});

/** A base with a rounding bug, and a head that commits `files` on top of it. */
function repo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-prove-not-run-"));
  const git = (...args: string[]) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
      ].concat(args),
      { cwd: dir, stdio: "ignore" },
    );
  const commit = (content: Record<string, string>) => {
    for (const [name, text] of Object.entries(content)) writeFileSync(join(dir, name), text);
    git("add", "-A");
    git("commit", "-q", "--no-verify", "-m", "change");
  };
  git("init", "-q");
  commit({ "shop.mjs": "export const price = (n) => Math.floor(n);\n" });
  commit(files);
  return dir;
}

describe("proveFix when the tests cannot run on the base", () => {
  const head = 'import { test } from "node:test";\n';
  const cases: Record<string, { files: Record<string, string>; command?: string }> = {
    "the test imports a file the fix adds": {
      files: {
        "tax.mjs": "export const tax = 1;\n",
        "a.test.mjs": `${head}import { tax } from "./tax.mjs";\ntest("t", () => void tax);\n`,
      },
    },
    "the test imports a name the fix adds": {
      files: {
        "shop.mjs": "export const extra = 1;\nexport const price = (n) => Math.floor(n);\n",
        "a.test.mjs": `${head}import { extra } from "./shop.mjs";\ntest("t", () => void extra);\n`,
      },
    },
    "the command runs a file the base does not have": {
      files: { "a.test.mjs": `${head}test("t", () => {});\n`, "run.mjs": "process.exit(0);\n" },
      command: "node run.mjs",
    },
  };
  for (const [name, { files, command }] of Object.entries(cases)) {
    it(`is no proof when ${name}`, async (t) => {
      const dir = repo(files);
      t.after(() => rmTemp(dir));
      const report = await proveFix({ cwd: dir, command });
      assert.equal(report.headPassed, true);
      assert.equal(report.proved, false, report.reason);
      assert.equal(report.baseFailed, false);
      assert.ok(report.baseNotRun);
    });
  }
});
