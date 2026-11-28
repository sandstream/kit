import { it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkLicenses } from "./check-licenses.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const failure: ExecResult = { ok: false, stdout: "", stderr: "", exitCode: 1 };
const rootPackage = { name: "fixture-root", version: "1.0.0" };
const mit = { licenses: "MIT" };
const rootReport = { "fixture-root@1.0.0": mit };

type TestPackage = {
  name: string;
  version: string;
  dependencies?: Record<string, string>;
  license?: string;
};

function writeManifest(dir: string, manifest: TestPackage): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
}

function packageDirectory(root: string, name: string): string {
  return join(root, "node_modules", ...name.split("/"));
}

function writeProject(root: string, packages: readonly TestPackage[] = []): void {
  writeManifest(root, {
    ...rootPackage,
    dependencies: Object.fromEntries(packages.map(({ name, version }) => [name, version])),
  });
  for (const pkg of packages) writeManifest(packageDirectory(root, pkg.name), pkg);
}

type FixtureRows = Record<string, { licenses: unknown; licenseFile?: unknown }>;

function installedReport(
  root: string,
  packages: readonly TestPackage[],
  rows: FixtureRows,
): string {
  const paths = new Map([["fixture-root@1.0.0", realpathSync(root)]]);
  for (const { name, version } of packages) {
    paths.set(name + "@" + version, realpathSync(packageDirectory(root, name)));
  }
  return JSON.stringify(
    Object.fromEntries(
      Object.entries(rows).map(([id, row]) => {
        const path = paths.get(id);
        return [id, path === undefined ? row : { ...row, path }];
      }),
    ),
  );
}

for (const [name, output, expected] of [
  [
    "stdout error after stderr warning",
    { stdout: "Error: cannot read dependencies", stderr: "npm WARN deprecated" },
    /Error: cannot read dependencies/,
  ],
  ["timeout", { timedOut: true }, /time limit/],
  ["truncated output", { truncated: true }, /buffer limit/],
  ["empty failure", {}, /exit 1/],
  ["failure with a partial valid report", { stdout: "{}" }, /failed/],
  ["malformed report", { ok: true, exitCode: 0, stdout: "not json" }, /not a valid license report/],
  ["array report", { ok: true, exitCode: 0, stdout: "[]" }, /not a valid license report/],
  ["primitive report", { ok: true, exitCode: 0, stdout: "42" }, /not a valid license report/],
  [
    "invalid package entry",
    { ok: true, exitCode: 0, stdout: '{"x@1.0.0":42}' },
    /not a valid license report/,
  ],
] as const) {
  it(`keeps ${name} visible as an incomplete license scan`, async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-license-result-"));
    try {
      writeProject(root);
      const result = await checkLicenses(root, {
        resolveToolBin: async () => "scanner",
        execFileNoThrow: async () => ({ ...failure, ...output }),
      });
      assert.equal(result.status, "warn");
      assert.equal(result.didNotRun, true);
      assert.match(result.detail, expected);
      assert.doesNotMatch(result.suggestion ?? "", /install/i);
    } finally {
      rmTemp(root);
    }
  });
}

it("preserves a copyleft finding when the scanner completes", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-license-finding-"));
  try {
    const packages = [{ name: "fixture", version: "1.0.0" }];
    writeProject(root, packages);
    const result = await checkLicenses(root, {
      resolveToolBin: async () => "scanner",
      execFileNoThrow: async () => ({
        ok: true,
        exitCode: 0,
        stderr: "npm WARN deprecated",
        stdout: installedReport(root, packages, {
          ...rootReport,
          "fixture@1.0.0": {
            licenses: "GPL-3.0",
            licenseFile: join(root, "node_modules", "fixture", "LICENSE"),
          },
        }),
      }),
    });
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "medium");
    assert.equal(result.didNotRun, undefined);
    assert.match(result.detail, /fixture@1.0.0 \(GPL-3.0\)/);
    assert.equal(result.evidenceStatus, "complete");
    assert.equal(result.hasFindings, true);
    assert.deepEqual(result.findingSources, [
      {
        severity: "medium",
        package: { ecosystem: "npm", name: "fixture", version: "1.0.0" },
        evidence: {
          status: "missing",
          reported: [{ file: "node_modules/fixture/LICENSE", pattern: "GPL-3.0" }],
        },
      },
    ]);
  } finally {
    rmTemp(root);
  }
});

it("reports a real child process error after its warning and redacts its credential", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-license-process-"));
  try {
    writeProject(root);
    const scanner = join(root, "scanner.cjs");
    const token = `ghp_${"A".repeat(40)}`;
    writeFileSync(
      scanner,
      `console.error("npm WARN deprecated"); process.emit("error", new Error(${JSON.stringify(`EACCES: permission denied https://user:${token}@example.invalid`)}));`,
    );
    const result = await checkLicenses(root, {
      resolveToolBin: async () => process.execPath,
      execFileNoThrow: (bin, args, options) => execFileNoThrow(bin, [scanner, ...args], options),
    });
    assert.equal(result.didNotRun, true);
    assert.match(result.detail, /EACCES: permission denied/);
    assert.doesNotMatch(result.detail, /npm WARN|ghp_/);
  } finally {
    rmTemp(root);
  }
});

const LGPL_PACKAGES = [
  { name: "@img/sharp-libvips-darwin-arm64", version: "1.3.4" },
  { name: "left-pad", version: "1.3.0" },
];
const LGPL_REPORT = {
  ...rootReport,
  "@img/sharp-libvips-darwin-arm64@1.3.4": { licenses: "LGPL-3.0-or-later" },
  "left-pad@1.3.0": mit,
};

type LicenseFixtureOptions = {
  report?: FixtureRows;
  exitCode?: number;
  packages?: TestPackage[];
  unavailable?: boolean;
};

async function licenseResult(
  kitToml: string | null,
  {
    report = LGPL_REPORT,
    exitCode = 0,
    packages = LGPL_PACKAGES,
    unavailable = false,
  }: LicenseFixtureOptions = {},
) {
  const root = mkdtempSync(join(tmpdir(), "kit-license-allow-"));
  try {
    writeProject(root, packages);
    if (kitToml !== null) writeFileSync(join(root, ".kit.toml"), kitToml);
    return await checkLicenses(root, {
      resolveToolBin: async () => (unavailable ? null : "scanner"),
      execFileNoThrow: async () => ({
        ok: exitCode === 0,
        exitCode,
        stderr: "",
        stdout: installedReport(root, packages, report),
      }),
    });
  } finally {
    rmTemp(root);
  }
}

function invalidAllowSource(line?: number) {
  const label = { file: ".kit.toml", pattern: "license-allow-entry-incomplete" };
  return {
    severity: "low",
    evidence:
      line === undefined
        ? { status: "missing", reported: [label] }
        : { status: "located", locations: [{ ...label, line }] },
  };
}

const invalidAllow = [
  "[licenses.allow]",
  '"@img/sharp-libvips-*" = { license = "LGPL-3.0-or-later" }',
  "",
].join("\r\n");

it("accepts a copyleft package that the repo allowlists with a reason", async () => {
  const result = await licenseResult(
    '[licenses.allow]\n"@img/sharp-libvips-*" = { license = "LGPL-3.0-or-later", reason = "dynamically linked optional binary of sharp" }\n',
  );
  assert.equal(result.status, "pass");
  assert.equal(result.evidenceStatus, "complete-empty");
  assert.equal(result.hasFindings, undefined);
  assert.equal(result.findingSources, undefined);
  assert.match(result.detail, /1 accepted/);
  assert.match(result.detail, /@img\/sharp-libvips-darwin-arm64@1\.3\.4/);
});

it("still warns when the allowlisted package reports a different license", async () => {
  const result = await licenseResult(
    '[licenses.allow]\n"@img/sharp-libvips-*" = { license = "LGPL-2.1", reason = "dynamically linked" }\n',
  );
  assert.equal(result.status, "warn");
  assert.match(result.detail, /1 copyleft license/);
});

it("rejects an allowlist entry without a reason and keeps the warning", async () => {
  const result = await licenseResult(invalidAllow);
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "medium");
  assert.equal(result.hasFindings, true);
  assert.equal(result.evidenceStatus, "complete");
  assert.equal(result.expectedLocatedFindingCount, 1);
  assert.equal(result.expectedReportedFindingCount, 1);
  assert.match(result.detail, /no reason/);
  assert.match(result.detail, /@img\/sharp-libvips-\*/);
  assert.deepEqual(result.findingSources, [
    {
      severity: "medium",
      package: { ecosystem: "npm", name: "@img/sharp-libvips-darwin-arm64", version: "1.3.4" },
      evidence: { status: "missing", reported: [{ pattern: "LGPL-3.0-or-later" }] },
    },
    invalidAllowSource(2),
  ]);
});

it("cites incomplete entries even when the scanner finds no copyleft license", async () => {
  const config = [
    "version = 1",
    "[licenses.allow]",
    'fixture-absent = { license = "GPL-3.0", reason = "  " }',
    'fixture-missing = { reason = "fixture reason must stay private" }',
    "",
  ].join("\r\n");
  const result = await licenseResult(config, { report: rootReport, packages: [] });
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "low");
  assert.equal(result.hasFindings, true);
  assert.equal(result.evidenceStatus, "complete");
  assert.equal(result.didNotRun, undefined);
  assert.equal(result.expectedLocatedFindingCount, 2);
  assert.equal(result.expectedReportedFindingCount, 0);
  assert.deepEqual(result.findingSources, [invalidAllowSource(3), invalidAllowSource(4)]);
  assert.doesNotMatch(JSON.stringify(result), /fixture reason must stay private/);
});

it("keeps a report-only source when an exception declaration has no verified line", async () => {
  const result = await licenseResult(
    'version = 1\nlicenses.allow.fixture.reason = "fixture justification"\n',
    { report: rootReport, packages: [] },
  );
  assert.equal(result.evidenceStatus, "complete");
  assert.equal(result.hasFindings, true);
  assert.equal(result.expectedLocatedFindingCount, 0);
  assert.equal(result.expectedReportedFindingCount, 1);
  assert.deepEqual(result.findingSources, [invalidAllowSource()]);
});

it("retains verified local warnings through unavailable and partial scanner coverage", async () => {
  const cases = [
    { options: { unavailable: true }, evidenceStatus: "unavailable", scanIncomplete: undefined },
    { options: { exitCode: 1, report: {} }, evidenceStatus: "unavailable", scanIncomplete: true },
    { options: { report: rootReport }, evidenceStatus: "partial", scanIncomplete: true },
  ] as const;
  for (const { options, evidenceStatus, scanIncomplete } of cases) {
    const result = await licenseResult(invalidAllow, options);
    assert.equal(result.status, "warn");
    assert.equal(result.didNotRun, true);
    assert.equal(result.evidenceStatus, evidenceStatus);
    assert.equal(result.scanIncomplete, scanIncomplete);
    assert.equal(result.hasFindings, true);
    assert.match(result.detail, /no reason or license/);
    assert.doesNotMatch(result.detail, /no problematic licenses found/);
    assert.deepEqual(result.findingSources, [invalidAllowSource(2)]);
  }
});

it("matches an exact package name without a wildcard, and not a longer name", async () => {
  const exact = await licenseResult(
    '[licenses.allow]\n"@img/sharp-libvips-darwin-arm64" = { license = "LGPL-3.0-or-later", reason = "dynamic" }\n',
  );
  assert.equal(exact.status, "pass");
  const prefixOnly = await licenseResult(
    '[licenses.allow]\n"@img/sharp-libvips" = { license = "LGPL-3.0-or-later", reason = "dynamic" }\n',
  );
  assert.equal(prefixOnly.status, "warn");
});

it("keeps today's verdict when the repo has no .kit.toml", async () => {
  const result = await licenseResult(null);
  assert.equal(result.status, "warn");
});

it("retains findings from readable entries beside malformed entries or a failed process", async () => {
  const good = {
    ...rootReport,
    "@test/pkg@1.0.0": { licenses: "AGPL-3.0", licenseFile: "pkg/LICENSE" },
  };
  const packages = [{ name: "@test/pkg", version: "1.0.0" }];
  const reports = [
    await licenseResult(null, {
      report: { ...good, "bad@1": { licenses: 42 } },
      packages,
    }),
    await licenseResult(null, { report: good, exitCode: 1, packages }),
  ];
  for (const result of reports) {
    assert.equal(result.evidenceStatus, "partial");
    assert.equal(result.status, "warn");
    assert.equal(result.scanIncomplete, true);
    assert.equal(result.hasFindings, true);
    assert.deepEqual(result.findingSources, [
      {
        severity: "medium",
        package: { ecosystem: "npm", name: "@test/pkg", version: "1.0.0" },
        evidence: { status: "missing", reported: [{ file: "pkg/LICENSE", pattern: "AGPL-3.0" }] },
      },
    ]);
  }
});

it("applies an exception only to its exact license in a native array", async () => {
  const result = await licenseResult(
    '[licenses.allow]\n"example" = { license = "GPL-3.0", reason = "reviewed exception" }\n',
    {
      report: {
        ...rootReport,
        "example@1.0.0": { licenses: ["GPL-3.0", "MIT", "AGPL-3.0", "AGPL-3.0"] },
      },
      packages: [{ name: "example", version: "1.0.0" }],
    },
  );
  assert.equal(result.evidenceStatus, "complete");
  assert.match(result.detail, /1 copyleft license\(s\).*1 accepted/);
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence),
    [{ status: "missing", reported: [{ pattern: "AGPL-3.0" }] }],
  );
});

it("keeps the license and package when optional file metadata is malformed", async () => {
  for (const licenseFile of [null, "", 42, "broken\u001b[31mLICENSE"]) {
    const result = await licenseResult(null, {
      report: {
        ...rootReport,
        "fixture@1.0.0": { licenses: "GPL-3.0", licenseFile },
      },
      packages: [{ name: "fixture", version: "1.0.0" }],
    });
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "medium");
    assert.equal(result.hasFindings, true);
    assert.equal(result.evidenceStatus, "partial");
    assert.equal(result.scanIncomplete, true);
    assert.deepEqual(result.findingSources, [
      {
        severity: "medium",
        package: { ecosystem: "npm", name: "fixture", version: "1.0.0" },
        evidence: { status: "missing", reported: [{ pattern: "GPL-3.0" }] },
      },
    ]);
    assert.doesNotMatch(JSON.stringify(result), /31mLICENSE/);
  }
});

it("does not verify coverage when a successful scanner returns no license information", async () => {
  for (const [report, expected] of [
    [{}, "missing"],
    [{ "fixture@1": { licenses: "UNKNOWN" } }, "partial"],
    [{ "fixture@1": { licenses: ["MIT", null] } }, "partial"],
  ] as const) {
    const result = await licenseResult(null, { report });
    assert.equal(result.evidenceStatus, expected);
    assert.equal(result.status, "warn");
    assert.equal(result.didNotRun, true);
  }
});

const transitivePackage = { name: "fixture-transitive", version: "2.0.0", license: "MIT" };
const parentPackage = {
  name: "fixture-parent",
  version: "1.0.0",
  dependencies: { [transitivePackage.name]: transitivePackage.version },
};
function productionFixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-license-production-")));
  t.after(() => rmTemp(root));
  writeProject(root, [parentPackage]);
  const parent = packageDirectory(root, parentPackage.name);
  const transitive = packageDirectory(parent, transitivePackage.name);
  writeManifest(transitive, transitivePackage);
  const directReport = {
    "fixture-root@1.0.0": { ...mit, path: root },
    "fixture-parent@1.0.0": { ...mit, path: parent },
  };
  const transitiveRow = { ...mit, path: transitive };
  const exactReport = { ...directReport, "fixture-transitive@2.0.0": transitiveRow };
  return { root, transitive, transitiveRow, directReport, exactReport };
}

function successfulReport(
  rows: Record<string, { licenses: string; path: string }>,
  onScan?: () => void,
) {
  return {
    resolveToolBin: async () => "scanner",
    execFileNoThrow: async (): Promise<ExecResult> => {
      onScan?.();
      return { ok: true, exitCode: 0, stderr: "", stdout: JSON.stringify(rows) };
    },
  };
}

for (const [description, substitutedId] of [
  ["omits an installed transitive package", undefined],
  ["reports a substitute version for an installed transitive package", "fixture-transitive@2.0.1"],
] as const) {
  it("marks coverage partial when a successful report " + description, async (t) => {
    const { root, directReport, transitiveRow } = productionFixture(t);
    const rows = substitutedId ? { ...directReport, [substitutedId]: transitiveRow } : directReport;
    const result = await checkLicenses(root, successfulReport(rows));
    assert.equal(result.status, "warn");
    assert.equal(result.evidenceStatus, "partial");
    assert.equal(result.didNotRun, true);
    assert.equal(result.scanIncomplete, true);
  });
}

it("accepts a successful report with the root and all installed production package identities", async (t) => {
  const { root, exactReport } = productionFixture(t);
  const result = await checkLicenses(root, successfulReport(exactReport));
  assert.equal(result.status, "pass");
  assert.equal(result.evidenceStatus, "complete-empty");
  assert.equal(result.didNotRun, undefined);
});

it("marks coverage partial when a package points to a different source directory", async (t) => {
  const { root, exactReport } = productionFixture(t);
  const substitute = join(root, "substituted-source");
  writeManifest(substitute, transitivePackage);
  const rows = {
    ...exactReport,
    "fixture-transitive@2.0.0": { ...mit, path: substitute },
  };
  const result = await checkLicenses(root, successfulReport(rows));
  assert.equal(result.status, "warn");
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(result.didNotRun, true);
  assert.equal(result.scanIncomplete, true);
});

it("retains a GPL finding when a successful report omits a transitive package", async (t) => {
  const { root, directReport } = productionFixture(t);
  const result = await checkLicenses(
    root,
    successfulReport({
      ...directReport,
      "fixture-parent@1.0.0": { ...directReport["fixture-parent@1.0.0"], licenses: "GPL-3.0" },
    }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(result.didNotRun, true);
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.hasFindings, true);
  assert.deepEqual(result.findingSources, [
    {
      severity: "medium",
      package: { ecosystem: "npm", name: "fixture-parent", version: "1.0.0" },
      evidence: { status: "missing", reported: [{ pattern: "GPL-3.0" }] },
    },
  ]);
});

it("marks coverage partial when a manifest changes without changing its package identity", async (t) => {
  const { root, transitive, exactReport } = productionFixture(t);
  const result = await checkLicenses(
    root,
    successfulReport(exactReport, () => {
      writeManifest(transitive, { ...transitivePackage, license: "ISC" });
    }),
  );
  assert.equal(result.status, "warn");
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(result.didNotRun, true);
  assert.equal(result.scanIncomplete, true);
});
