import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { it, type TestContext } from "node:test";
import {
  fakeNpmAudit,
  initNpmAuditTarget,
  npmPath,
} from "./check-security-cwd-fixture.test-support.js";
import { npmAuditInventoryDigest, npmAuditJsonDigest } from "./npm-audit-identity.js";
import { diffReports, loadReport, runPrescan } from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "prescan-npm-audit-"));
  t.after(() => rmTemp(root));
  const repo = join(root, "repo");
  const bin = join(root, "bin");
  mkdirSync(repo);
  mkdirSync(bin);
  execFileSync("git", ["init", "-q"], { cwd: repo });
  initNpmAuditTarget(repo);
  const env = { PATH: npmPath(bin), KIT_AIRGAP: "0", NODE_OPTIONS: "" };
  const original = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  Object.assign(process.env, env);
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  const scan = (persist = false) =>
    runPrescan({ root, deep: true, onlyChecks: ["npm-audit"], persist, outDir: join(root, "out") });
  return { root, repo, bin, scan };
}

function setAudit(
  { repo, bin }: ReturnType<typeof fixture>,
  version: string,
  severity: "high" | "low",
  observed: boolean,
): void {
  const lockfile = join(repo, "package-lock.json");
  const path = "node_modules/demo";
  writeFileSync(
    lockfile,
    JSON.stringify({ lockfileVersion: 3, packages: { "": {}, [path]: { version } } }),
  );
  const report = {
    auditReportVersion: 2,
    vulnerabilities: {
      demo: { name: "demo", severity, via: [{ severity, url: "https://example.invalid/test" }] },
    },
    metadata: {
      vulnerabilities: {
        critical: 0,
        high: 0,
        moderate: 0,
        low: 0,
        info: 0,
        total: 1,
        [severity]: 1,
      },
      dependencies: { total: 1 },
    },
  };
  const observation = JSON.stringify({
    state: "complete",
    lock: npmAuditJsonDigest(realpathSync(lockfile)),
    inventory: npmAuditInventoryDigest([[path, "demo", version]]),
    report: npmAuditJsonDigest(report),
  });
  const script = [
    `process.stdout.write(${JSON.stringify(JSON.stringify(report))});`,
    observed
      ? `process.stderr.write("KIT_NPM_AUDIT_OBSERVATION " + process.env.KIT_NPM_AUDIT_OBSERVATION + " " + ${JSON.stringify(observation)} + "\\n");`
      : "",
    `process.exitCode = ${severity === "high" ? 1 : 0};`,
  ].join("\n");
  const mockPath = join(repo, "audit-fixture.cjs");
  writeFileSync(mockPath, script);
  fakeNpmAudit(bin, repo, `exec "${process.execPath}" "${mockPath}"`, script);
}

it("records missing npm coverage without starting npm in a root or repository air gap", async (t) => {
  const { root, repo, bin, scan } = fixture(t);
  fakeNpmAudit(
    bin,
    repo,
    ": > .npm-started",
    "require('node:fs').writeFileSync('.npm-started', '');",
  );
  for (const rootOffline of [true, false]) {
    writeFileSync(join(root, ".kit.toml"), `[air_gap]\nenabled = ${rootOffline}\n`);
    writeFileSync(join(repo, ".kit.toml"), `[air_gap]\nenabled = ${!rootOffline}\n`);
    const report = await scan();
    assert.equal(report.findings.length, 1);
    const [row] = report.findings;
    assert.equal(row.category, "npm-audit-skipped");
    assert.equal(row.evidenceStatus, "unavailable");
    assert.equal(row.didNotRun, true);
    assert.match(row.detail, /air-gap/i);
    assert.equal(existsSync(join(repo, ".npm-started")), false);
    assert.equal(report.npmAuditCoverage, undefined);
  }
});

it("keeps high findings from partial audits without issuing a coverage witness", async (t) => {
  const fr = fixture(t);
  setAudit(fr, "1.0.0", "high", false);
  const report = await fr.scan();
  assert.equal(report.npmAuditCoverage, undefined);
  assert.deepEqual(
    report.findings.map(({ category, severity, evidenceStatus }) => [
      category,
      severity,
      evidenceStatus,
    ]),
    [
      ["npm-audit", "high", undefined],
      ["npm-audit-error", "medium", "partial"],
    ],
  );
});

it("persists verified npm coverage and credits a high finding's absence after a lockfile update", async (t) => {
  const fr = fixture(t);
  setAudit(fr, "1.0.0", "high", true);
  const baseline = await fr.scan(true);
  assert.ok(baseline.reportPath);
  assert.equal(baseline.findings[0]?.category, "npm-audit");
  const witness = [{ repo: fr.repo, lockfile: "package-lock.json" }];
  assert.deepEqual(baseline.npmAuditCoverage, witness);
  await delay(5);
  setAudit(fr, "2.0.0", "low", true);
  const latest = await fr.scan(true);
  assert.ok(latest.reportPath);
  assert.deepEqual(latest.findings, []);
  const savedLatest = await loadReport(latest.reportPath);
  assert.deepEqual(savedLatest.npmAuditCoverage, witness);
  const diff = diffReports(await loadReport(baseline.reportPath), savedLatest);
  assert.deepEqual(diff.removed, baseline.findings);
  assert.equal(diff.unverified, undefined);
  assert.equal(diff.coverageGaps, undefined);
});
