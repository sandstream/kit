import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isSafeGitRef, isSafeRelativeTestPath, proveFix } from "./prove-fix.js";

function initBugFixRepo(testBody: string): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-prove-fix-repo-"));
  const git = (...args: string[]) =>
    execFileSync("git", args, {
      cwd: dir,
      stdio: "ignore",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test",
        GIT_AUTHOR_EMAIL: "test@example.com",
        GIT_COMMITTER_NAME: "Test",
        GIT_COMMITTER_EMAIL: "test@example.com",
      },
    });
  git("init", "-q");
  writeFileSync(join(dir, "math.mjs"), "export const add = (a, b) => a - b;\n");
  git("add", "math.mjs");
  git("commit", "-q", "-m", "buggy base");
  writeFileSync(join(dir, "math.mjs"), "export const add = (a, b) => a + b;\n");
  writeFileSync(join(dir, "math.test.mjs"), testBody);
  git("add", "math.mjs", "math.test.mjs");
  git("commit", "-q", "-m", "fix add with regression test");
  return dir;
}

describe("proveFix validation helpers", () => {
  it("rejects unsafe relative paths and option-like git refs", () => {
    assert.equal(isSafeRelativeTestPath("src/math.test.mjs"), true);
    assert.equal(isSafeRelativeTestPath("../escape.test.mjs"), false);
    assert.equal(isSafeRelativeTestPath("/abs/path.test.mjs"), false);
    assert.equal(isSafeRelativeTestPath("-flag.test.mjs"), false);
    assert.equal(isSafeGitRef("HEAD~1"), true);
    assert.equal(isSafeGitRef("--exec=evil"), false);
  });
});

describe("proveFix end-to-end verification", () => {
  it("proves a genuine fix whose regression test fails on base and passes on head", async () => {
    const dir = initBugFixRepo(
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\nimport { add } from "./math.mjs";\ntest("adds", () => { assert.equal(add(2, 3), 5); });\n',
    );
    try {
      const report = await proveFix({ cwd: dir, baseRef: "HEAD~1" });
      assert.equal(report.proved, true);
      assert.equal(report.headPassed, true);
      assert.equal(report.baseFailed, true);
      assert.deepEqual(report.testFiles, ["math.test.mjs"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses when head fails too after the base run: something else changed in between", async () => {
    const dir = initBugFixRepo(
      `import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, writeFileSync } from "node:fs";
test("passes once per machine", () => {
  const ranBefore = existsSync(process.env.KIT_TEST_RAN_MARK);
  writeFileSync(process.env.KIT_TEST_RAN_MARK, "x");
  assert.equal(ranBefore, false);
});
`,
    );
    process.env.KIT_TEST_RAN_MARK = join(dir, ".git", "ran");
    try {
      const report = await proveFix({ cwd: dir, baseRef: "HEAD~1" });
      assert.equal(report.proved, false, report.reason);
      assert.equal(report.baseFailed, true);
      assert.equal(report.headPassed, false);
      assert.match(report.reason, /passed on head, then failed there/);
    } finally {
      delete process.env.KIT_TEST_RAN_MARK;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a tautological test that already passes on base", async () => {
    const dir = initBugFixRepo(
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("tautology", () => { assert.equal(1, 1); });\n',
    );
    try {
      const report = await proveFix({ cwd: dir, baseRef: "HEAD~1" });
      assert.equal(report.proved, false);
      assert.equal(report.headPassed, true);
      assert.equal(report.baseFailed, false);
      assert.match(report.reason, /already passed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
