import assert from "node:assert/strict";
import { mkdtemp, realpath, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { settleScanner } from "./scan-result.js";
import { runTrivyWithCoverage } from "./scan-trivy-coverage.js";
import { SCANNERS } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const FILE = "package-lock.json";
const NAME = "fixture-package";
const VERSION = "1.0.0";
const PACKAGE_ID = NAME + "@" + VERSION;
const RULE = "CVE-2099-0001";
const PACKAGE_LINE = 7;
const TITLE = "Synthetic package advisory";
const MODE = "trivy-fs";
const scanner = SCANNERS.find(({ id }) => id === "trivy")!;
assert.equal(scanner.evidence, MODE);

function lockText(version: string) {
  const manifest = {
    name: "trivy-line-fixture",
    version: "1.0.0",
    dependencies: { [NAME]: version },
  };
  return [
    "{",
    '  "name": "trivy-line-fixture",',
    '  "version": "1.0.0",',
    '  "lockfileVersion": 3,',
    '  "packages": {',
    `    "": ${JSON.stringify(manifest)},`,
    `    "node_modules/${NAME}": {`,
    `      "version": "${version}"`,
    "    }",
    "  }",
    "}",
  ].join("\r\n");
}

type Hint = "unique" | "missing" | "ambiguous";

function trivyPackage(line: number | undefined) {
  return {
    ID: PACKAGE_ID,
    Name: NAME,
    Version: VERSION,
    FilePath: FILE,
    ...(line === undefined ? {} : { Locations: [{ StartLine: line, EndLine: line + 2 }] }),
  };
}

function nativeReport(root: string, hint: Hint) {
  const entry = trivyPackage(hint === "missing" ? undefined : PACKAGE_LINE);
  return JSON.stringify({
    SchemaVersion: 2,
    ArtifactName: root,
    ArtifactType: "filesystem",
    Results: [
      {
        Target: FILE,
        Class: "lang-pkgs",
        Type: "npm",
        Packages: hint === "ambiguous" ? [entry, trivyPackage(2)] : [entry],
        Vulnerabilities: [
          {
            VulnerabilityID: RULE,
            PkgID: PACKAGE_ID,
            PkgName: NAME,
            InstalledVersion: VERSION,
            Severity: "HIGH",
            Title: TITLE,
          },
        ],
      },
    ],
  });
}

type ConversionFixture = { severity?: "note"; extraLocation?: boolean; duplicate?: boolean };

function convertedReport(line: number, fixture: ConversionFixture = {}) {
  const location = (startLine: number) => ({
    physicalLocation: { artifactLocation: { uri: FILE }, region: { startLine } },
  });
  const finding = {
    ruleId: RULE,
    level: fixture.severity ?? "error",
    message: { text: `Package: ${NAME}\nInstalled Version: ${VERSION}\n${TITLE}` },
    locations: [location(line), ...(fixture.extraLocation ? [location(2)] : [])],
  };
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Trivy" } },
        results: fixture.duplicate
          ? [finding, { ...finding, locations: [location(2)] }]
          : [finding],
      },
    ],
  });
}

async function scanFixture(
  t: TestContext,
  {
    line = PACKAGE_LINE,
    hint = "unique",
    replace = false,
    localVersion = VERSION,
    prefix = "",
    conversion,
  }: {
    line?: number;
    hint?: Hint;
    replace?: boolean;
    localVersion?: string;
    prefix?: string;
    conversion?: ConversionFixture;
  } = {},
) {
  const fixture = await mkdtemp(join(tmpdir(), "kit-trivy-fs-line-"));
  t.after(() => rmTemp(fixture));
  const root = await realpath(fixture);
  const file = join(root, FILE);
  const contents = prefix + lockText(localVersion);
  await writeFile(file, contents);
  const commands: string[] = [];
  const processResult = await runTrivyWithCoverage(root, scanner.args, MODE, async (args, cwd) => {
    assert.equal(cwd, root);
    commands.push(args[0]!);
    if (args[0] === "fs") {
      assert.equal(args.at(-1), root);
      if (replace) {
        const next = join(root, "replacement.json");
        await writeFile(next, contents);
        await rename(next, file);
      }
      return { ok: true, exitCode: 0, stdout: nativeReport(root, hint), stderr: "" };
    }
    assert.equal(args[0], "convert");
    return { ok: true, exitCode: 0, stdout: convertedReport(line, conversion), stderr: "" };
  });
  const { run, findings } = settleScanner(scanner, processResult);
  assert.deepEqual(commands, ["fs", "convert"]);
  assert.equal(run.findings, 1);
  assert.equal(findings?.length, 1);
  const finding = findings?.[0];
  assert.ok(finding);
  assert.equal(finding.name, "Trivy: " + RULE);
  assert.equal(finding.status, "fail");
  assert.equal(finding.severity, "high");
  return { run, finding, sarif: processResult.stdout };
}

it("uses the witnessed Trivy package line when the SARIF converter disagrees", async (t) => {
  const { run, finding, sarif } = await scanFixture(t, { line: 2 });
  assert.equal(run.status, "partial");
  assert.deepEqual(finding.sourceEvidence, {
    status: "located",
    locations: [{ file: FILE, line: PACKAGE_LINE, pattern: RULE }],
  });
  assert.doesNotMatch(sarif, /"startLine"\s*:\s*2\b/);
});

it("keeps complete Trivy coverage when both reports match the witnessed line", async (t) => {
  const { run, finding } = await scanFixture(t);
  assert.equal(run.status, "ran");
  assert.deepEqual(finding.sourceEvidence, {
    status: "located",
    locations: [{ file: FILE, line: PACKAGE_LINE, pattern: RULE }],
  });
});

it("reconciles extra, duplicate and downgraded converter claims without another finding", async (t) => {
  for (const conversion of [
    { extraLocation: true },
    { duplicate: true },
    { severity: "note" },
  ] as const) {
    const { run, finding, sarif } = await scanFixture(t, { conversion });
    assert.equal(run.status, "partial");
    assert.deepEqual(finding.sourceEvidence, {
      status: "located",
      locations: [{ file: FILE, line: PACKAGE_LINE, pattern: RULE }],
    });
    assert.doesNotMatch(sarif, /"startLine"\s*:\s*2\b/);
  }
});

it("keeps one Trivy finding without a line for unverified package evidence", async (t) => {
  const cases = [
    { hint: "missing" as const },
    { hint: "ambiguous" as const },
    { replace: true },
    { localVersion: "2.0.0" },
    { prefix: "\r\n" },
  ];
  for (const options of cases) {
    const { finding, sarif } = await scanFixture(t, options);
    assert.deepEqual(finding.sourceEvidence, {
      status: "missing",
      reported: [{ file: FILE, pattern: RULE }],
    });
    assert.doesNotMatch(sarif, /"startLine"\s*:/);
  }
});
