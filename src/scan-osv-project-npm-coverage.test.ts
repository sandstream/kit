import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { securityCheckToJson } from "./check-run.js";
import { toSarif } from "./sbom.js";
import { runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const FILE = "app/package-lock.json";
const OUTSIDE_FILE = "../outside/package-lock.json";
const ADVISORY = "CVE-2099-0002";
const npmPackage = { ecosystem: "npm", name: "@fixture/component", version: "2.0.0" };
const oldVersion = "1.0.0";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
assert.equal(scanner.evidence, "osv-project");

function lockText(directVersion: string) {
  return [
    "{",
    '  "name": "fixture-app",',
    '  "version": "1.0.0",',
    '  "lockfileVersion": 3,',
    '  "requires": true,',
    '  "packages": {',
    `    "": {"name": "fixture-app", "version": "1.0.0", "dependencies": {"@fixture/component": "${directVersion}", "fixture-wrapper": "1.0.0"}},`,
    `    "node_modules/@fixture/component": {"version": "${directVersion}"},`,
    '    "node_modules/fixture-wrapper": {"version": "1.0.0", "dependencies": {"@fixture/component": "2.0.0"}},',
    '    "node_modules/fixture-wrapper/node_modules/@fixture/component": {"version": "2.0.0"}',
    "  }",
    "}",
  ].join("\r\n");
}

function report(
  path: string,
  type: string,
  directVersion: string,
  conflictingType: boolean,
  omitWrapper: boolean,
) {
  return JSON.stringify({
    results: [
      {
        source: { path, type },
        packages: [
          ...(omitWrapper
            ? []
            : [{ package: { ecosystem: "npm", name: "fixture-wrapper", version: "1.0.0" } }]),
          ...(directVersion === npmPackage.version
            ? []
            : [{ package: { ...npmPackage, version: directVersion } }]),
          {
            package: npmPackage,
            vulnerabilities: [{ id: ADVISORY, summary: "Synthetic dependency advisory" }],
          },
        ],
      },
      ...(conflictingType ? [{ source: { path, type: "git" }, packages: [] }] : []),
    ],
  });
}

async function scanFixture(
  t: TestContext,
  {
    duplicate = false,
    replace = false,
    claimedFile = FILE,
    claimedType = "lockfile",
    conflictingType = false,
    omitWrapper = false,
  }: {
    duplicate?: boolean;
    replace?: boolean;
    claimedFile?: string;
    claimedType?: string;
    conflictingType?: boolean;
    omitWrapper?: boolean;
  } = {},
) {
  const fixture = await mkdtemp(join(tmpdir(), "kit-osv-project-npm-"));
  t.after(() => rmTemp(fixture));
  const root = join(await realpath(fixture), "project");
  const file = join(root, FILE);
  const directVersion = duplicate ? npmPackage.version : oldVersion;
  const text = lockText(directVersion);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, text);
  if (claimedFile === OUTSIDE_FILE) {
    const outside = join(root, OUTSIDE_FILE);
    await mkdir(dirname(outside), { recursive: true });
    await writeFile(outside, text);
  }
  const process = await runOsvWithCoverage(
    root,
    scanner.args,
    async (args, cwd) => {
      assert.equal(cwd, root);
      assert.ok(args.includes("--all-packages"));
      if (replace) {
        const replacement = join(root, "replacement.json");
        await writeFile(replacement, text);
        await rename(replacement, file);
      }
      return {
        ok: false,
        exitCode: 1,
        stdout: report(claimedFile, claimedType, directVersion, conflictingType, omitWrapper),
        stderr: "",
      };
    },
    false,
  );
  const result = settleScanner(scanner, process);
  assert.equal(result.findings?.length, 1);
  const finding = result.findings?.[0];
  assert.ok(finding);
  assert.equal(finding.name, `${npmPackage.name}@${npmPackage.version}: ${ADVISORY}`);
  assert.equal(finding.status, "fail");
  assert.equal(finding.severity, "high");
  const json = securityCheckToJson(finding);
  assert.deepEqual(json.findingSources, [
    { package: npmPackage, severity: "high", evidence: json.sourceEvidence },
  ]);
  return { run: result.run, finding, json };
}

it("locates the scoped OSV npm package with the exact version and keeps its line in SARIF", async (t) => {
  const { run, finding, json } = await scanFixture(t);
  const expected = { status: "located", locations: [{ file: FILE, line: 10, pattern: ADVISORY }] };
  assert.equal(run.status, "ran");
  assert.deepEqual(json.sourceEvidence, expected);
  const imported = ingestStrict("sarif", JSON.stringify(toSarif([finding])));
  assert.ok(imported.ok);
  assert.deepEqual(imported.findings[0]?.sourceEvidence, expected);
  assert.deepEqual(imported.findings[0]?.findingSources, json.findingSources);
});

it("keeps an OSV npm finding without a line for duplicate slots or a replaced lockfile", async (t) => {
  for (const options of [{ duplicate: true }, { replace: true }]) {
    const { json } = await scanFixture(t, options);
    assert.deepEqual(json.sourceEvidence, {
      status: "missing",
      reported: [{ file: FILE, pattern: ADVISORY }],
    });
  }
});

it("keeps OSV positives without lines for external or mismatched source reports", async (t) => {
  for (const options of [{ claimedFile: OUTSIDE_FILE }, { claimedType: "sbom" }]) {
    const { run, json } = await scanFixture(t, options);
    assert.equal(run.status, "partial");
    assert.equal(json.sourceEvidence?.status, "missing");
    assert.equal(json.sourceEvidence?.reported?.[0]?.pattern, ADVISORY);
  }
});

it("withholds a line when an OSV report assigns different source types to the same path", async (t) => {
  const { run, json } = await scanFixture(t, { conflictingType: true });
  assert.equal(run.status, "partial");
  assert.deepEqual(json.sourceEvidence, {
    status: "missing",
    reported: [{ file: FILE, pattern: ADVISORY }],
  });
});

it("keeps a located OSV npm finding while the lockfile package coverage is partial", async (t) => {
  const { run, json } = await scanFixture(t, { omitWrapper: true });
  assert.equal(run.status, "partial");
  assert.equal(run.reportGap, "partial");
  assert.deepEqual(json.sourceEvidence, {
    status: "located",
    locations: [{ file: FILE, line: 10, pattern: ADVISORY }],
  });
});
