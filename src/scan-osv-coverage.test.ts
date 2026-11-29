import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { it } from "node:test";

import { ingestStrict } from "./adapters/ingest.js";
import { toSarif } from "./sbom.js";
import { runOsvSbomWithCoverage, runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const source = (path: string, findings = false) => ({
  source: { path, type: "lockfile" },
  packages: [
    {
      package: { name: "proof-package", version: "1.0.0", ecosystem: "Go" },
      ...(findings ? { vulnerabilities: [{ id: "test-advisory", summary: "Test finding" }] } : {}),
    },
  ],
});

async function workspace(files: string[], verify: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-delegate-"));
  try {
    for (const file of files) {
      const path = join(root, file);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, "");
    }
    await verify(root);
  } finally {
    rmTemp(root);
  }
}

it("rejects a required scan with an omitted source and retains the reported finding", () =>
  workspace(["go.mod", join("nested", "Cargo.lock")], async (root) => {
    const result = await runOsvWithCoverage(
      root,
      scanner.args,
      async (args, cwd) => {
        assert.equal(cwd, root);
        assert(args.includes("--all-packages"));
        return {
          ok: false,
          exitCode: 1,
          stdout: JSON.stringify({ results: [source("go.mod", true)] }),
          stderr: "",
        };
      },
      false,
    );
    const { run, findings } = settleScanner(scanner, result);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.equal(findings?.length, 1);
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
  }));

it("accepts a clean report after every planned source appears", () =>
  workspace(["go.mod", join("nested", "Cargo.lock")], async (root) => {
    const result = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => ({
        ok: true,
        exitCode: 0,
        stdout: JSON.stringify({
          results: [source("go.mod"), source(join(root, "nested", "Cargo.lock"))],
        }),
        stderr: "",
      }),
      false,
    );
    const { run } = settleScanner(scanner, result);
    assert.equal(run.status, "ran");
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, true);
  }));

it("requires a complete empty inventory to accept the OSV no-sources exit", () =>
  workspace([join(".terraform", "providers", "go.mod")], async (root) => {
    const run = async () => ({ ok: false, exitCode: 128, stdout: "", stderr: "" });
    const included = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(included.status, "partial");
    assert.equal(included.reportGap, "missing");
    const excluded = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, true),
    ).run;
    assert.equal(excluded.status, "not-applicable");
    assert.equal(excluded.noTarget, true);
  }));

it("compares the delegated report with npm lockfiles in each directory", () =>
  workspace(["package-lock.json", join("nested", "package-lock.json")], async (root) => {
    const plan = { requiredScanners: [scanner.id] };
    const child = join("nested", "package-lock.json");
    const rootName = "fixture-root-dependency";
    const childName = "fixture-child-dependency";
    const npmSource = (path: string, ...names: string[]) => ({
      source: { path, type: "lockfile" },
      packages: names.map((name) => ({ package: { name, version: "1.0.0", ecosystem: "npm" } })),
    });
    const lockText = (name: string) =>
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { name: "fixture", version: "1.0.0" },
          [`node_modules/${name}`]: { version: "1.0.0" },
        },
      });
    await writeFile(join(root, "package-lock.json"), lockText(rootName));
    await writeFile(join(root, child), lockText(childName));
    const reported = [npmSource("package-lock.json", rootName)];
    const run = async () => ({
      ok: true,
      exitCode: 0,
      stdout: JSON.stringify({ results: reported }),
      stderr: "",
    });
    const partial = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(partial.status, "partial");
    assert.ok(partial.reason?.includes(child));
    assert.equal(scanHealthGate([partial], plan).ok, false);

    reported[0] = npmSource("package-lock.json", rootName, childName);
    reported.push(npmSource(join(root, child)));
    const wrongLock = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(wrongLock.status, "partial");
    assert.equal(scanHealthGate([wrongLock], plan).ok, false);

    reported[0] = npmSource("package-lock.json", rootName);
    reported[1] = npmSource(join(root, child), childName);
    const complete = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(complete.status, "ran");
    assert.equal(scanHealthGate([complete], plan).ok, true);
  }));

it("accepts an empty OSV npm result when the observed lockfile has no packages to report", () =>
  workspace(["package-lock.json"], async (root) => {
    await writeFile(
      join(root, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { "": { name: "fixture", version: "1.0.0" } },
      }),
    );
    const report = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => ({
        ok: true,
        exitCode: 0,
        stdout: JSON.stringify({
          results: [{ source: { path: "package-lock.json", type: "lockfile" }, packages: [] }],
        }),
        stderr: "",
      }),
      false,
    );
    assert.equal(settleScanner(scanner, report).run.status, "ran");
  }));

it("rejects the wrong or unreported SBOM and retains reported findings", () =>
  workspace(["target/bom.json"], async (root) => {
    await writeFile(join(root, SBOM_FILE), sbomText(otherVersion));
    const sbom = { ...scanner, evidence: "osv-sbom" as const };
    const args = ["scan", "source", "-L", join("target", "bom.json")];
    const wrong = source(join(root, "target", "other-bom.json"), true);
    wrong.source.type = "sbom";
    const run = async () => ({
      ok: false,
      exitCode: 1,
      stdout: JSON.stringify({ results: [wrong] }),
      stderr: "",
    });
    const partial = settleScanner(sbom, await runOsvSbomWithCoverage(root, args, run));
    assert.equal(partial.run.status, "partial");
    assert.equal(partial.run.reportGap, "partial");
    assert.equal(partial.findings?.length, 1);
    const empty = settleScanner(
      sbom,
      await runOsvSbomWithCoverage(root, args, async () => ({
        ok: true,
        exitCode: 0,
        stdout: '{"results":[]}',
        stderr: "",
      })),
    );
    assert.equal(empty.run.status, "partial");
    assert.equal(empty.run.reportGap, "missing");
  }));

it("accepts an inherited SBOM path and detects mutation during the scan", () =>
  workspace(["target/bom.json", "child/settings"], async (root) => {
    const child = join(root, "child");
    const file = join(root, "target", "bom.json");
    await writeFile(file, sbomText(otherVersion));
    const args = ["scan", "source", "-L", file];
    const run = async () => ({
      ok: true,
      exitCode: 0,
      stdout: JSON.stringify({
        results: [
          {
            source: { path: file, type: "sbom" },
            packages: [{ package: sbomPackage }, { package: sbomPeerPackage }],
          },
        ],
      }),
      stderr: "",
    });
    const sbom = { ...scanner, evidence: "osv-sbom" as const };
    const covered = settleScanner(sbom, await runOsvSbomWithCoverage(child, args, run));
    assert.equal(covered.run.status, "ran");
    assert.deepEqual(covered.run.targetFiles, [join("..", "target", "bom.json")]);
    const changed = settleScanner(
      sbom,
      await runOsvSbomWithCoverage(child, args, async () => {
        await writeFile(file, "new bytes");
        return run();
      }),
    );
    assert.equal(changed.run.status, "partial");
    assert.match(changed.run.reason ?? "", /changed during the scan/);
  }));

const SBOM_FILE = "target/bom.json";
const SBOM_ADVISORY = "CVE-2099-0001";
const sbomPackage = { ecosystem: "npm", name: "fixture-component", version: "1.0.0" };
const sbomPeerPackage = { ...sbomPackage, version: "2.0.0" };
const sbomComponent = {
  type: "library",
  "bom-ref": "fixture-component",
  name: sbomPackage.name,
  version: sbomPackage.version,
  purl: "pkg:npm/fixture-component@1.0.0",
};
const otherVersion = {
  ...sbomComponent,
  "bom-ref": "other-version",
  version: sbomPeerPackage.version,
  purl: "pkg:npm/fixture-component@2.0.0",
};

function sbomText(otherComponent: typeof sbomComponent): string {
  return [
    "{",
    '  "bomFormat": "CycloneDX",',
    '  "specVersion": "1.6",',
    '  "components": [',
    `    ${JSON.stringify(otherComponent)},`,
    `    ${JSON.stringify(sbomComponent)}`,
    "  ]",
    "}",
  ].join("\r\n");
}

async function scanCleanSbom(
  root: string,
  packages: { package: typeof sbomPackage }[],
  peer = otherVersion,
) {
  const file = join(root, SBOM_FILE);
  await writeFile(file, sbomText(peer));
  const sbom = { ...scanner, evidence: "osv-sbom" as const };
  const process = await runOsvSbomWithCoverage(root, ["scan", "source", "-L", file], async () => ({
    ok: true,
    exitCode: 0,
    stdout: JSON.stringify({
      results: [{ source: { path: SBOM_FILE, type: "sbom" }, packages }],
    }),
    stderr: "",
  }));
  return settleScanner(sbom, process);
}

it("rejects a clean OSV report that omits the selected SBOM components", () =>
  workspace([SBOM_FILE], async (root) => {
    const { run, findings } = await scanCleanSbom(root, []);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.deepEqual(findings, []);
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
  }));

it("accepts a clean OSV report that includes both exact selected SBOM versions", () =>
  workspace([SBOM_FILE], async (root) => {
    const { run, findings } = await scanCleanSbom(root, [
      { package: sbomPeerPackage },
      { package: sbomPackage },
    ]);
    assert.equal(run.status, "ran");
    assert.equal(run.reportGap, undefined);
    assert.deepEqual(findings, []);
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, true);
  }));

it("does not collapse a malformed PURL suffix into a covered OSV package", () =>
  workspace([SBOM_FILE], async (root) => {
    for (const suffix of ["?bad=%zz", "?type=jar&TYPE=zip", "\n"]) {
      const { run, findings } = await scanCleanSbom(root, [{ package: sbomPackage }], {
        ...sbomComponent,
        "bom-ref": "invalid-suffix",
        purl: sbomComponent.purl + suffix,
      });
      assert.equal(run.status, "partial");
      assert.deepEqual(findings, []);
      assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
    }
  }));

async function scanSbomFinding(
  root: string,
  {
    claimedFile = SBOM_FILE,
    claimedType = "sbom",
    change = false,
    cwd = root,
    otherComponent = otherVersion,
    reportOther = otherComponent.version !== sbomComponent.version,
  }: {
    claimedFile?: string;
    claimedType?: string;
    change?: boolean;
    cwd?: string;
    otherComponent?: typeof sbomComponent;
    reportOther?: boolean;
  },
) {
  const file = join(root, SBOM_FILE);
  const text = sbomText(otherComponent);
  await writeFile(file, text);
  const sbom = { ...scanner, evidence: "osv-sbom" as const };
  const result = await runOsvSbomWithCoverage(cwd, ["scan", "source", "-L", file], async () => {
    if (change) await writeFile(file, "\r\n" + text);
    return {
      ok: false,
      exitCode: 1,
      stdout: JSON.stringify({
        results: [
          {
            source: { path: claimedFile, type: claimedType },
            packages: [
              { package: sbomPackage, vulnerabilities: [{ id: SBOM_ADVISORY }] },
              ...(reportOther ? [{ package: sbomPeerPackage }] : []),
            ],
          },
        ],
      }),
      stderr: "",
    };
  });
  const settled = settleScanner(sbom, result);
  assert.equal(settled.findings?.length, 1);
  const finding = settled.findings?.[0];
  assert.ok(finding);
  assert.equal(finding.name, `fixture-component@1.0.0: ${SBOM_ADVISORY}`);
  assert.equal(finding.status, "fail");
  assert.equal(finding.severity, "high");
  assert.deepEqual(finding.findingSources, [
    { severity: "high", package: sbomPackage, evidence: finding.sourceEvidence },
  ]);
  return { run: settled.run, finding };
}

it("preserves the exact OSV SBOM component line in findings and SARIF", () =>
  workspace([SBOM_FILE], async (root) => {
    const { run, finding } = await scanSbomFinding(root, {});
    const expected = {
      status: "located",
      locations: [{ file: SBOM_FILE, line: 6, pattern: SBOM_ADVISORY }],
    };
    assert.equal(run.status, "ran");
    assert.deepEqual(finding.sourceEvidence, expected);
    const exported = ingestStrict("sarif", JSON.stringify(toSarif([finding])));
    assert.ok(exported.ok);
    assert.deepEqual(exported.findings[0]?.sourceEvidence, expected);
    assert.deepEqual(exported.findings[0]?.findingSources, finding.findingSources);
  }));

it("keeps a located OSV finding when the report omits another SBOM version", () =>
  workspace([SBOM_FILE], async (root) => {
    const { run, finding } = await scanSbomFinding(root, { reportOther: false });
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
    assert.deepEqual(finding.sourceEvidence, {
      status: "located",
      locations: [{ file: SBOM_FILE, line: 6, pattern: SBOM_ADVISORY }],
    });
  }));

it("marks an OSV scan incomplete if the SBOM has an unsupported component identity", () =>
  workspace([SBOM_FILE], async (root) => {
    const { run, finding } = await scanSbomFinding(root, {
      otherComponent: { ...otherVersion, purl: "pkg:generic/fixture-component@2.0.0" },
      reportOther: false,
    });
    assert.equal(run.status, "partial");
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
    assert.deepEqual(finding.sourceEvidence, {
      status: "located",
      locations: [{ file: SBOM_FILE, line: 6, pattern: SBOM_ADVISORY }],
    });
  }));

it(
  "refuses SBOM coverage for a reported path that reaches a different file through a symlink",
  { skip: process.platform === "win32" && "This fixture requires POSIX symlink resolution" },
  () =>
    workspace([SBOM_FILE, "other/bom.json", "other/nested/.keep"], async (root) => {
      const actual = join(root, "other", "bom.json");
      await writeFile(actual, sbomText(otherVersion));
      await symlink(join(root, "other", "nested"), join(root, "target", "jump"), "dir");
      const claimedFile = ["target", "jump", "..", "bom.json"].join(sep);
      // Preserve the parent segment until the filesystem resolves the symlink.
      assert.equal(await realpath(root + sep + claimedFile), await realpath(actual));

      const { run, finding } = await scanSbomFinding(root, { claimedFile });
      assert.equal(run.status, "partial");
      assert.equal(run.reportGap, "partial");
      assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
      assert.equal(finding.sourceEvidence?.status, "missing");
    }),
);

it("keeps OSV positives without a line for ambiguous or unbound SBOM components", () =>
  workspace([SBOM_FILE, "child/settings"], async (root) => {
    const duplicate = await scanSbomFinding(root, {
      otherComponent: { ...sbomComponent, "bom-ref": "duplicate-component" },
    });
    assert.equal(duplicate.run.status, "ran");
    assert.deepEqual(duplicate.finding.sourceEvidence, {
      status: "missing",
      reported: [{ file: SBOM_FILE, pattern: SBOM_ADVISORY }],
    });

    for (const options of [
      { change: true },
      { claimedFile: "target/other-bom.json" },
      { claimedType: "lockfile" },
    ]) {
      const { run, finding } = await scanSbomFinding(root, options);
      assert.equal(run.status, "partial");
      assert.equal(finding.sourceEvidence?.status, "missing");
    }

    const aliased = await scanSbomFinding(root, { claimedFile: "target/../target/bom.json" });
    assert.equal(aliased.run.status, "ran");
    assert.equal(aliased.finding.sourceEvidence?.status, "missing");

    const inherited = await scanSbomFinding(root, {
      cwd: join(root, "child"),
      claimedFile: join(root, SBOM_FILE),
    });
    assert.equal(inherited.run.status, "ran");
    assert.equal(inherited.finding.sourceEvidence?.status, "missing");
  }));
