import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { checkOsvScanner } from "./osv-source-check.js";
import { runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const advised = "TEST-REGISTRY-COVERAGE";
const ruby = { ecosystem: "RubyGems", name: "fixture-ruby", version: "1.2.3" };
const dart = { ecosystem: "Pub", name: "fixture_dart", version: "2.1.0" };
const gemfile = [
  "GEM",
  "  remote: https://rubygems.org/",
  "  specs:",
  "    fixture-ruby (1.2.3)",
  "",
  "PLATFORMS",
  "  ruby",
  "",
  "DEPENDENCIES",
  "  fixture-ruby (= 1.2.3)",
  "",
  "BUNDLED WITH",
  "   2.5.22",
  "",
].join("\n");
const pubspec = [
  "packages:",
  "  fixture_dart:",
  '    dependency: "direct main"',
  "    description:",
  "      name: fixture_dart",
  '      sha256: "' + "a".repeat(64) + '"',
  '      url: "https://pub.dev"',
  "    source: hosted",
  '    version: "2.1.0"',
  "sdks:",
  '  dart: ">=3.0.0 <4.0.0"',
  "",
].join("\n");

type ReportedPackage = { package: typeof ruby; vulnerabilities?: { id: string }[] };

function source(path: string, ...packages: ReportedPackage[]) {
  return { source: { path, type: "lockfile" }, packages };
}

async function inspect(root: string, results: ReturnType<typeof source>[], exitCode = 0) {
  const exec = async () => ({
    ok: exitCode === 0,
    exitCode,
    stdout: JSON.stringify({ results }),
    stderr: "",
  });
  const check = await checkOsvScanner(root, { resolve: async () => "osv-scanner", exec });
  const scan = settleScanner(scanner, await runOsvWithCoverage(root, scanner.args, exec, false));
  const gate = scanHealthGate([scan.run], { requiredScanners: [scanner.id] });
  return { check, scan, gate };
}

it("requires each Ruby and Dart package to match the observed lockfile in both entry points", async () => {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-registries-"));
  try {
    const child = join(root, "dart");
    await mkdir(child);
    const rubyFile = "gems.locked";
    const dartFile = join("dart", "pubspec.lock");
    await writeFile(join(root, rubyFile), gemfile);
    await writeFile(join(root, dartFile), pubspec);
    const complete = await inspect(root, [
      source(rubyFile, { package: ruby }),
      source(dartFile, { package: dart }),
    ]);
    assert.equal(complete.check.status, "pass", complete.check.detail);
    assert.equal(complete.check.evidenceStatus, "complete-empty");
    assert.equal(complete.scan.run.status, "ran", complete.scan.run.reason);
    assert.equal(complete.gate.ok, true);

    const rubyFinding = { package: ruby, vulnerabilities: [{ id: advised }] };
    const reports = [
      [source(rubyFile), source(dartFile, { package: dart })],
      [
        source(rubyFile, { package: ruby }),
        source(dartFile, { package: { ...dart, version: "1.0.0" } }),
      ],
      [source(rubyFile, rubyFinding), source(dartFile)],
    ];
    for (const [index, rows] of reports.entries()) {
      const positive = index === reports.length - 1;
      const incomplete = await inspect(root, rows, positive ? 1 : 0);
      assert.equal(incomplete.check.evidenceStatus, "partial", incomplete.check.detail);
      assert.equal(incomplete.check.scanIncomplete, true);
      assert.equal(incomplete.scan.run.status, "partial", incomplete.scan.run.reason);
      assert.equal(incomplete.scan.run.reportGap, "partial");
      assert.equal(incomplete.gate.ok, false);
      if (positive) {
        assert.match(JSON.stringify(incomplete.check.findingSources), /TEST-REGISTRY-COVERAGE/);
        assert.match(JSON.stringify(incomplete.scan.findings), /TEST-REGISTRY-COVERAGE/);
      }
    }

    const directoryLock = join("wrong-kind", "pubspec.lock");
    await mkdir(join(root, directoryLock), { recursive: true });
    const genuineRows = [source(rubyFile, { package: ruby }), source(dartFile, { package: dart })];
    for (const rows of [genuineRows, [...genuineRows, source(directoryLock)]]) {
      const incomplete = await inspect(root, rows);
      assert.equal(incomplete.check.evidenceStatus, "partial", incomplete.check.detail);
      assert.equal(incomplete.scan.run.reportGap, "partial", incomplete.scan.run.reason);
      assert.equal(incomplete.gate.ok, false);
    }
  } finally {
    rmTemp(root);
  }
});
