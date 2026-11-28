import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { it, type TestContext } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import {
  fakeNpmAudit,
  initNpmAuditTarget,
  npmPath,
} from "./check-security-cwd-fixture.test-support.js";
import { checkNpmAudit } from "./check-security.js";
import {
  npmAuditInventoryDigest,
  npmAuditJsonDigest,
  type NpmAuditIdentity,
} from "./npm-audit-identity.js";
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

function writeAuditOutput(
  { repo, bin }: ReturnType<typeof fixture>,
  report: object,
  identities: readonly NpmAuditIdentity[],
  exitCode: number,
  observed: boolean,
): void {
  const observation = JSON.stringify({
    state: "complete",
    lock: npmAuditJsonDigest(realpathSync(join(repo, "package-lock.json"))),
    inventory: npmAuditInventoryDigest(identities),
    report: npmAuditJsonDigest(report),
  });
  const script = [
    `process.stdout.write(${JSON.stringify(JSON.stringify(report))});`,
    observed
      ? `process.stderr.write("KIT_NPM_AUDIT_OBSERVATION " + process.env.KIT_NPM_AUDIT_OBSERVATION + " " + ${JSON.stringify(observation)} + "\\n");`
      : "",
    `process.exitCode = ${exitCode};`,
  ].join("\n");
  const mockPath = join(repo, "audit-fixture.cjs");
  writeFileSync(mockPath, script);
  fakeNpmAudit(bin, repo, `exec "${process.execPath}" "${mockPath}"`, script);
}

function setAudit(
  project: ReturnType<typeof fixture>,
  version: string,
  severity: "high" | "low",
  observed: boolean,
): void {
  const lockfile = join(project.repo, "package-lock.json");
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
  const exitCode = severity === "high" ? 1 : 0;
  writeAuditOutput(project, report, [[path, "demo", version]], exitCode, observed);
}

const NESTED_ADVISORY = "GHSA-2222-3333-4444";

async function nestedAuditRow(
  t: TestContext,
  resolvedName: string,
  { parent = "a", reportedName = "b", matchingInventory = true } = {},
) {
  const project = fixture(t);
  const node = `node_modules/${parent}/node_modules/b`;
  const parentKey = JSON.stringify(parent);
  const effectiveParentKey = parent === "a" ? '"\\u0061"' : parentKey;
  const storedVersion = resolvedName === "b" ? "2.0.0" : `npm:${resolvedName}@2.0.0`;
  writeFileSync(
    join(project.repo, "package-lock.json"),
    [
      "{",
      '  "lockfileVersion": 1,',
      '  "dependencies": {',
      `    ${parentKey}: {"version": "1.0.0", "dependencies": {"b": {"version": "1.0.0"}}},`,
      `    ${effectiveParentKey}: {`,
      '      "version": "2.0.0",',
      '      "dependencies": {',
      '        "b": {"version": "1.0.0"},',
      `        "\\u0062": {"version": "${storedVersion}"}`,
      "      }",
      "    },",
      '    "b": {"version": "3.0.0"},',
      '    "c": {"version": "1.0.0", "dependencies": {"b": {"version": "3.0.0"}}}',
      "  }",
      "}",
    ].join("\r\n"),
  );
  const identities: NpmAuditIdentity[] = [
    [`node_modules/${parent}`, parent, "2.0.0"],
    [node, resolvedName, "2.0.0"],
    ["node_modules/b", "b", "3.0.0"],
    ["node_modules/c", "c", "1.0.0"],
    ["node_modules/c/node_modules/b", "b", "3.0.0"],
  ];
  const report = {
    auditReportVersion: 2,
    vulnerabilities: {
      [reportedName]: {
        name: reportedName,
        severity: "high",
        nodes: [node],
        via: [{ severity: "high", url: `https://github.com/advisories/${NESTED_ADVISORY}` }],
      },
    },
    metadata: {
      vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 },
      dependencies: { total: identities.length },
    },
  };
  writeAuditOutput(project, report, matchingInventory ? identities : identities.slice(1), 1, true);
  const row = securityCheckToJson(await checkNpmAudit(project.repo));
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "high");
  assert.equal(row.evidenceStatus, matchingInventory ? "complete" : "partial");
  assert.equal(row.scanIncomplete, matchingInventory ? undefined : true);
  return row;
}

it("locates the effective nested npm lock key among duplicate and sibling keys", async (t) => {
  const row = await nestedAuditRow(t, "b");
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "located",
        locations: [{ file: "package-lock.json", line: 9, pattern: NESTED_ADVISORY }],
      },
    ],
  );
});

it("locates a nested alias under a scoped package named node_modules", async (t) => {
  const actual = "@vendor/real";
  const row = await nestedAuditRow(t, actual, {
    parent: "@fixture/node_modules",
    reportedName: actual,
  });
  assert.deepEqual(
    row.findingSources?.map(({ package: pkg, evidence }) => ({ name: pkg?.name, evidence })),
    [
      {
        name: actual,
        evidence: {
          status: "located",
          locations: [{ file: "package-lock.json", line: 9, pattern: NESTED_ADVISORY }],
        },
      },
    ],
  );
});

it("keeps an unmatched nested npm alias as a report-only finding", async (t) => {
  const row = await nestedAuditRow(t, "fixture-actual");
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [{ status: "missing", reported: [{ file: "package-lock.json", pattern: NESTED_ADVISORY }] }],
  );
});

it("omits a nested npm source line when the observed inventory differs", async (t) => {
  const row = await nestedAuditRow(t, "b", { matchingInventory: false });
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [{ status: "missing", reported: [{ file: "package-lock.json", pattern: NESTED_ADVISORY }] }],
  );
});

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
