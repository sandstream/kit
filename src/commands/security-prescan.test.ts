import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import {
  fakeNpmAudit,
  initNpmAuditTarget,
  npmPath,
  writeNpmAuditCwdFixture,
} from "../check-security-cwd-fixture.test-support.js";
import { BUILTIN_CHECKS, type PrescanReport } from "../security-prescan.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-prescan-command-"));
  t.after(() => rmTemp(root));
  const home = join(root, "home");
  const repo = join(root, "repo");
  const bin = join(root, "bin");
  for (const dir of [home, repo, bin]) mkdirSync(dir);
  execFileSync("git", ["init", "-q"], { cwd: repo });
  initNpmAuditTarget(repo);
  const run = (...flags: string[]) =>
    runCli(["security", "prescan", repo, "--format=json", ...flags], repo, {
      HOME: home,
      USERPROFILE: home,
      PATH: npmPath(bin),
      KIT_AIRGAP: "0",
      KIT_NON_INTERACTIVE: "1",
      KIT_READ_ONLY: "0",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_NO_DOWNLOAD: "1",
      KIT_AUDIT_ANCHOR: "0",
    });
  return { bin, repo, run };
}

const otherChecks = BUILTIN_CHECKS.map(({ name }) => name).filter((name) => name !== "npm-audit");

it("fails an explicitly requested npm prescan when air gap prevents it from running", async (t) => {
  const { bin, repo, run } = fixture(t);
  writeFileSync(join(repo, ".kit.toml"), "[air_gap]\nenabled = true\n");
  const marker = ".npm-started";
  fakeNpmAudit(
    bin,
    repo,
    `: > "${marker}"`,
    `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "");`,
  );

  const requested = await run("--deep", "--only", "npm-audit");
  assert.equal(requested.exitCode, 1, requested.stdout + requested.stderr);
  assert.match(requested.stderr, /npm audit coverage is unavailable/i);
  const report = JSON.parse(requested.stdout) as PrescanReport;
  assert.equal(report.findings[0]?.category, "npm-audit-skipped");
  assert.equal(report.findings[0]?.evidenceStatus, "unavailable");
  assert.equal(report.findings[0]?.didNotRun, true);
  assert.ok(report.reportPath);

  const comparison = await run("--deep", "--only=npm-audit", `--vs-baseline=${report.reportPath}`);
  assert.equal(comparison.exitCode, 1, comparison.stdout + comparison.stderr);
  assert.match(comparison.stdout, /"addedCount": 0/);
  assert.match(comparison.stdout, /"coverageGaps":/);
  assert.match(comparison.stdout, /npm-audit-skipped/);

  // The broad verdict stays informational. Exclude the other checks to keep this fixture local.
  const broad = await run("--deep", `--skip=${otherChecks.join(",")}`);
  assert.equal(broad.exitCode, 0, broad.stdout + broad.stderr);
  assert.match(broad.stdout, /npm-audit-skipped/);

  unlinkSync(join(repo, "package-lock.json"));
  const noLock = await run("--deep", "--only=npm-audit");
  assert.equal(noLock.exitCode, 0, noLock.stdout + noLock.stderr);
  assert.match(noLock.stdout, /no package-lock.json/);
  assert.equal(existsSync(join(repo, marker)), false);
});

it("fails an explicitly requested npm audit when clean-looking output lacks proof of coverage", async (t) => {
  const { bin, repo, run } = fixture(t);
  writeNpmAuditCwdFixture(bin, repo);
  const requested = await run("--deep", "--only=npm-audit");
  assert.equal(requested.exitCode, 1, requested.stdout + requested.stderr);
  assert.match(requested.stderr, /npm audit coverage is unavailable or incomplete/i);
  const report = JSON.parse(requested.stdout) as PrescanReport;
  assert.equal(report.findings[0]?.category, "npm-audit-error");
  assert.equal(report.findings[0]?.severity, "medium");
  assert.equal(report.findings[0]?.evidenceStatus, "partial");
  assert.equal(report.coveragePath, undefined);

  const broad = await run("--deep", `--skip=${otherChecks.join(",")}`);
  assert.equal(broad.exitCode, 0, broad.stdout + broad.stderr);
  assert.match(broad.stdout, /npm-audit-error/);

  const disabledByTier = await run("--only=npm-audit");
  assert.equal(disabledByTier.exitCode, 1, disabledByTier.stdout + disabledByTier.stderr);
  assert.match(disabledByTier.stderr, /requires --deep/);
});
