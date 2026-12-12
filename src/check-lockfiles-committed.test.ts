import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkLockfilesCommitted } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("reports all observed manifests for an ecosystem with no tracked lockfile", async (t) => {
  const target = mkdtempSync(join(tmpdir(), "kit-git-manifests-"));
  t.after(() => rmTemp(target));
  execFileSync("git", ["init", "-q"], { cwd: target });
  writeFileSync(join(target, "Pipfile"), "[packages]\n");
  writeFileSync(join(target, "pyproject.toml"), "[project]\n");

  const [result] = await checkLockfilesCommitted(target);
  assert.ok(result);
  const finding = securityCheckToJson(result);
  assert.equal(finding.status, "fail");
  assert.equal(finding.scanIncomplete, undefined);
  assert.deepEqual(finding.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [
      { file: "pyproject.toml", pattern: "lockfile-missing-from-git-index" },
      { file: "Pipfile", pattern: "lockfile-missing-from-git-index" },
    ],
  });
});

it("keeps a Git inspection failure separate from a confirmed lockfile finding", async (t) => {
  const target = mkdtempSync(join(tmpdir(), "kit-git-index-unavailable-"));
  t.after(() => rmTemp(target));
  writeFileSync(join(target, "Cargo.toml"), "[package]\n");

  const [result] = await checkLockfilesCommitted(target);
  assert.ok(result);
  const finding = securityCheckToJson(result);
  assert.equal(finding.status, "warn");
  assert.equal(finding.didNotRun, true);
  assert.equal(finding.evidenceStatus, "unavailable");
  assert.equal(finding.hasFindings, undefined);
  assert.equal(finding.findingSources, undefined);
});

it("uses the governed Git index when the caller supplied a different index", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-git-index-source-"));
  t.after(() => rmTemp(root));
  const target = join(root, "target");
  const other = join(root, "other");
  for (const dir of [target, other]) {
    mkdirSync(dir);
    execFileSync("git", ["init", "-q"], { cwd: dir });
    writeFileSync(join(dir, "Cargo.toml"), "[package]\n");
    writeFileSync(join(dir, "Cargo.lock"), "# fixture only\n");
  }
  execFileSync("git", ["add", "--", "Cargo.toml"], { cwd: target });
  execFileSync("git", ["add", "--", "Cargo.lock"], { cwd: other });
  const targetIndex = join(target, ".git", "index");
  const otherIndex = join(other, ".git", "index");
  const before = [readFileSync(targetIndex), readFileSync(otherIndex)];
  const prior = process.env.GIT_INDEX_FILE;
  process.env.GIT_INDEX_FILE = otherIndex;
  try {
    const [result] = await checkLockfilesCommitted(target);
    assert.equal(result?.status, "fail");
    assert.deepEqual([readFileSync(targetIndex), readFileSync(otherIndex)], before);
  } finally {
    if (prior === undefined) delete process.env.GIT_INDEX_FILE;
    else process.env.GIT_INDEX_FILE = prior;
  }
});

it("does not count a tracked child under a directory named like a lockfile", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-git-directory-lockfile-"));
  t.after(() => rmTemp(root));
  execFileSync("git", ["init", "-q"], { cwd: root });
  writeFileSync(join(root, "Cargo.toml"), "[package]\n");
  mkdirSync(join(root, "Cargo.lock"));
  writeFileSync(join(root, "Cargo.lock", "notes.txt"), "fixture only\n");
  execFileSync("git", ["add", "--", "Cargo.lock/notes.txt"], { cwd: root });

  const [result] = await checkLockfilesCommitted(root);
  assert.equal(result?.status, "fail");
});

it("keeps exact lockfile paths relative to a governed subdirectory", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-git-subproject-lockfile-"));
  t.after(() => rmTemp(root));
  execFileSync("git", ["init", "-q"], { cwd: root });
  writeFileSync(join(root, "Cargo.lock"), "# root fixture only\n");
  execFileSync("git", ["add", "--", "Cargo.lock"], { cwd: root });
  const project = join(root, "project");
  mkdirSync(project);
  writeFileSync(join(project, "Cargo.toml"), "[package]\n");
  const [missing] = await checkLockfilesCommitted(project);
  assert.equal(missing?.status, "fail");

  writeFileSync(join(project, "Cargo.lock"), "# project fixture only\n");
  execFileSync("git", ["add", "--", "Cargo.lock"], { cwd: project });
  const [tracked] = await checkLockfilesCommitted(project);
  assert.equal(tracked?.status, "pass");
});
