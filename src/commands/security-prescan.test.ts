import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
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
  const runWithEnv = (env: Record<string, string>, ...flags: string[]) =>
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
      ...env,
    });
  const run = (...flags: string[]) => runWithEnv({}, ...flags);
  return { bin, repo, run, runWithEnv };
}

const otherChecks = BUILTIN_CHECKS.map(({ name }) => name).filter((name) => name !== "npm-audit");
const otherBumblebeeChecks = BUILTIN_CHECKS.map(({ name }) => name).filter(
  (name) => name !== "bumblebee",
);
const broadBumblebee = `--skip=${otherBumblebeeChecks.join(",")}`;

function persistedBumblebeeGap(stdout: string, status: "unavailable" | "stale"): PrescanReport {
  const report = JSON.parse(stdout) as PrescanReport;
  const gaps = report.findings.filter(({ category }) => category === "bumblebee-coverage");
  assert.equal(gaps.length, 1);
  assert.equal(gaps[0]?.evidenceStatus, status);
  assert.ok(report.reportPath);
  const raw = readFileSync(report.reportPath, "utf8");
  const saved: unknown[] = raw
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(saved, report.findings);
  return report;
}

function writeBumblebeeReport(repo: string, includeFinding = true): void {
  const common = { schema_version: "0.1.0", scanner_name: "bumblebee", run_id: "fixture" };
  const exposure = {
    ...common,
    record_type: "finding",
    finding_type: "package_exposure",
    catalog_id: "fixture-catalog",
    catalog_name: "Fixture catalog",
    severity: "medium",
    ecosystem: "npm",
    normalized_name: "demo",
    version: "1.0.0",
    source_file: "package-lock.json",
  };
  const summary = {
    ...common,
    record_type: "scan_summary",
    profile: "project",
    status: "complete",
    timed_out: false,
    package_records_emitted: 0,
    package_records_suppressed: 1,
    findings_emitted: Number(includeFinding),
    files_considered: 1,
    roots: [{ path: repo }],
  };
  const records = includeFinding ? [exposure, summary] : [summary];
  const ndjson = records.map((record) => JSON.stringify(record)).join("\n") + "\n";
  // Bumblebee starts with the `scan` argument, which Node runs as this fixture file.
  writeFileSync(join(repo, "scan"), `process.stdout.write(${JSON.stringify(ndjson)});\n`);
}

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

it("fails explicit Bumblebee prescan for a missing executable", async (t) => {
  const { bin, repo, runWithEnv } = fixture(t);
  const env = {
    KIT_BUMBLEBEE: "1",
    KIT_BUMBLEBEE_BIN: join(bin, "missing-bumblebee"),
    KIT_BUMBLEBEE_CATALOG: join(repo, "catalog"),
  };
  const requested = await runWithEnv(env, "--deep", "--only", "bumblebee");
  assert.equal(requested.exitCode, 1, requested.stdout + requested.stderr);
  const report = persistedBumblebeeGap(requested.stdout, "unavailable");
  const gap = report.findings.find(({ category }) => category === "bumblebee-coverage");
  assert.equal(gap?.didNotRun, true);

  const broad = await runWithEnv(env, "--deep", broadBumblebee);
  assert.equal(broad.exitCode, 0, broad.stdout + broad.stderr);
  persistedBumblebeeGap(broad.stdout, "unavailable");
});

it("does not download Bumblebee under repository air gap with no local scanner", async (t) => {
  const { repo, runWithEnv } = fixture(t);
  writeFileSync(join(repo, ".kit.toml"), "[air_gap]\nenabled = true\n");
  const marker = join(repo, "fetch-attempted");
  const preload = join(repo, "fetch-probe.mjs");
  writeFileSync(
    preload,
    `import { writeFileSync } from "node:fs";
globalThis.fetch = async () => {
  writeFileSync(${JSON.stringify(marker)}, "");
  throw new Error("Unexpected fetch");
};
`,
  );
  const requested = await runWithEnv(
    {
      KIT_BUMBLEBEE: "1",
      KIT_BUMBLEBEE_BIN: "",
      KIT_NO_DOWNLOAD: "0",
      NODE_OPTIONS: "--import=" + pathToFileURL(preload).href,
    },
    "--deep",
    "--only=bumblebee",
  );
  assert.equal(requested.exitCode, 1, requested.stdout + requested.stderr);
  const report = persistedBumblebeeGap(requested.stdout, "unavailable");
  assert.match(report.findings[0]?.detail ?? "", /downloads are disabled/);
  assert.equal(existsSync(marker), false);
});

it("fails explicit stale Bumblebee coverage and keeps the scanner finding", async (t) => {
  const { repo, runWithEnv } = fixture(t);
  const catalog = join(repo, "catalog");
  mkdirSync(catalog);
  const entry = join(catalog, "fixture.json");
  writeFileSync(entry, "{}\n");
  const old = new Date("2000-01-01T00:00:00.000Z");
  utimesSync(entry, old, old);
  writeBumblebeeReport(repo);
  const env = {
    KIT_BUMBLEBEE: "1",
    KIT_BUMBLEBEE_BIN: process.execPath,
    KIT_BUMBLEBEE_CATALOG: catalog,
  };

  const requested = await runWithEnv(env, "--deep", "--only=bumblebee");
  assert.equal(requested.exitCode, 1, requested.stdout + requested.stderr);
  const report = persistedBumblebeeGap(requested.stdout, "stale");
  const exposure = report.findings.find(({ category }) => category === "supply-chain");
  assert.ok(exposure);
  assert.equal(exposure.severity, "medium");
  assert.match(exposure.detail, /npm\/demo@1\.0\.0/);

  const broad = await runWithEnv(env, "--deep", broadBumblebee);
  assert.equal(broad.exitCode, 0, broad.stdout + broad.stderr);
  persistedBumblebeeGap(broad.stdout, "stale");

  const fresh = new Date();
  utimesSync(entry, fresh, fresh);
  const freshRun = await runWithEnv(env, "--deep", "--only=bumblebee");
  assert.equal(freshRun.exitCode, 0, freshRun.stdout + freshRun.stderr);
  const freshReport = JSON.parse(freshRun.stdout) as PrescanReport;
  assert.deepEqual(
    freshReport.findings.map(({ category }) => category),
    ["supply-chain"],
  );
  assert.ok(freshReport.reportPath);
  assert.ok(freshReport.coveragePath);

  writeBumblebeeReport(repo, false);
  const compare = () =>
    runWithEnv(env, "--deep", "--only=bumblebee", `--vs-baseline=${freshReport.reportPath}`);
  const sameCatalog = await compare();
  assert.equal(sameCatalog.exitCode, 0, sameCatalog.stdout + sameCatalog.stderr);
  assert.equal(JSON.parse(sameCatalog.stdout).removedCount, 1);

  writeFileSync(entry, '{"description":"changed catalog fixture"}\n');
  const otherCatalog = await compare();
  assert.equal(otherCatalog.exitCode, 1, otherCatalog.stdout + otherCatalog.stderr);
  const diff = JSON.parse(otherCatalog.stdout);
  assert.equal(diff.removedCount, 0);
  assert.deepEqual(diff.unverified, freshReport.findings);
});
