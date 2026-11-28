import assert from "node:assert/strict";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import type { MalwareScanResult } from "../malware-scan.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { makeFixture, tool, type Fixture } from "./scan.test-support.js";

const posixScanner = {
  skip: process.platform === "win32" && "The fake scanner uses a POSIX executable shell script",
};

function fixture(t: TestContext): Fixture {
  const project = makeFixture();
  t.after(() => rmTemp(project.dir));
  return project;
}

function ordinaryArtifact(dir: string, name = "ordinary input.txt"): string {
  const path = join(dir, name);
  writeFileSync(path, "ordinary A\n");
  return realpathSync(path);
}

function shellLiteral(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function scannerLine(path: string, verdict: string): string {
  return "printf '%s\\n' " + shellLiteral(path + ": " + verdict);
}

async function scanArtifact(project: Fixture, args: string[], scanner: string) {
  tool(project, "clamscan", scanner);
  const run = await runCli(["security", "scan-artifact", ...args, "--json"], project.dir, {
    PATH: project.bin,
    KIT_AIRGAP: "1",
    KIT_NO_DOWNLOAD: "1",
    KIT_NON_INTERACTIVE: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_READ_ONLY: "1",
  });
  assert.ok(run.stdout.trim(), run.stderr);
  const report = JSON.parse(run.stdout) as MalwareScanResult;
  assert.equal(report.engine, "clamscan", run.stdout + run.stderr);
  return { run, report };
}

it("passes when the scanner reports OK for the exact artifact", posixScanner, async (t) => {
  const project = fixture(t);
  const target = ordinaryArtifact(project.dir);
  const { run, report } = await scanArtifact(project, [target], scannerLine(target, "OK"));
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.verdict, "clean");
  assert.equal(report.isGap, false);
  assert.equal(report.evidenceStatus, "complete-empty");
  assert.equal(report.ranScanner, true);
});

for (const mode of ["blank output", "a different file"] as const) {
  it("rejects a successful artifact scan with " + mode, posixScanner, async (t) => {
    const project = fixture(t);
    const target = ordinaryArtifact(project.dir);
    const other = ordinaryArtifact(project.dir, "different file.txt");
    const scanner = mode === "blank output" ? "exit 0" : scannerLine(other, "OK");
    const { run, report } = await scanArtifact(project, [target], scanner);
    assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
    assert.equal(report.verdict, "scanerror");
    assert.equal(report.isGap, true);
    assert.equal(report.evidenceStatus, mode === "blank output" ? "missing" : "partial");
  });
}

function logFileList(path: string): string {
  return [
    "for arg do",
    '  case "$arg" in',
    "    --file-list=*)",
    '      list="${arg#*=}"',
    '      while IFS= read -r item || [ -n "$item" ]; do',
    '        printf "%s\\n" "$item"',
    '      done < "$list" > ' + shellLiteral(path),
    "      ;;",
    "  esac",
    "done",
  ].join("\n");
}

it("rejects a recursive scan that omits a selected descendant", posixScanner, async (t) => {
  const project = fixture(t);
  const dir = join(project.dir, "input");
  const nested = join(dir, "nested");
  mkdirSync(nested, { recursive: true });
  const first = ordinaryArtifact(dir);
  const second = ordinaryArtifact(nested);
  const listCopy = join(project.dir, "scanner-inputs.txt");
  const body = logFileList(listCopy) + "\n" + scannerLine(first, "OK");
  const { run, report } = await scanArtifact(project, [realpathSync(dir), "--recursive"], body);
  assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.verdict, "scanerror");
  assert.equal(report.isGap, true);
  const scannedPaths = readFileSync(listCopy, "utf8").trimEnd().split("\n");
  assert.deepEqual(scannedPaths.sort(), [first, second].sort());
});

it("passes a recursive scan that confirms every selected file", posixScanner, async (t) => {
  const project = fixture(t);
  const dir = join(project.dir, "input");
  const nested = join(dir, "nested");
  mkdirSync(nested, { recursive: true });
  const first = ordinaryArtifact(dir, "text: with spaces.txt");
  const blank = join(realpathSync(nested), "empty.txt");
  writeFileSync(blank, "");
  const body = [scannerLine(first, "OK"), scannerLine(blank, "Empty file")].join("\n");
  const { run, report } = await scanArtifact(project, [dir, "--recursive"], body);
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.evidenceStatus, "complete-empty");
});

it("attaches only stable selected files to positive artifact results", posixScanner, async (t) => {
  const project = fixture(t);
  const dir = join(project.dir, "input");
  const nested = join(dir, "nested");
  mkdirSync(nested, { recursive: true });
  const first = ordinaryArtifact(dir, "first.bin");
  const second = ordinaryArtifact(nested, "second.bin");
  const foreign = join(project.dir, "outside-fixture.bin");
  const pattern = "Fixture.Signature";
  const positive = scannerLine(second, pattern + " FOUND");
  const cases = [
    [positive, "nested/second.bin", "complete"],
    [scannerLine(foreign, pattern + " FOUND"), undefined, "partial"],
    [
      positive + "\nprintf '%s\\n' 'different fixture bytes' > " + shellLiteral(second),
      undefined,
      "partial",
    ],
  ] as const;
  for (const [output, file, coverage] of cases) {
    const body = [scannerLine(first, "OK"), output, "exit 1"].join("\n");
    const { run, report } = await scanArtifact(project, [dir, "--recursive"], body);
    assert.notEqual(run.exitCode, 0);
    assert.equal(report.verdict, "malicious");
    assert.equal(report.evidenceStatus, coverage);
    assert.deepEqual(report.signatures, [pattern]);
    assert.deepEqual(report.findingSources, [
      { evidence: { status: "missing", reported: [file ? { file, pattern } : { pattern }] } },
    ]);
    assert.ok(!run.stdout.includes(foreign));
  }
});

it("uses standalone evidence when clamd omits the requested file", posixScanner, async (t) => {
  const project = fixture(t);
  const target = ordinaryArtifact(project.dir);
  tool(project, "clamdscan", "exit 0");
  const { run, report } = await scanArtifact(project, [target], scannerLine(target, "OK"));
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.evidenceStatus, "complete-empty");
  assert.match(report.detail, /standalone fallback/);
});

it(
  "retains the signature when the artifact scanner exits with an error",
  posixScanner,
  async (t) => {
    const project = fixture(t);
    const target = ordinaryArtifact(project.dir);
    const body = scannerLine(target, "Fixture-Signature FOUND") + "\nexit 2";
    const { run, report } = await scanArtifact(project, [target], body);
    assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
    assert.equal(report.verdict, "malicious");
    assert.deepEqual(report.signatures, ["Fixture-Signature"]);
  },
);

it("rejects OK after the artifact changes during the scan", posixScanner, async (t) => {
  const project = fixture(t);
  const target = ordinaryArtifact(project.dir);
  const changed = "ordinary B\n";
  const body = [
    "printf '%s' " + shellLiteral(changed) + " > " + shellLiteral(target),
    scannerLine(target, "OK"),
  ].join("\n");
  const { run, report } = await scanArtifact(project, [target], body);
  assert.equal(readFileSync(target, "utf8"), changed);
  assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.verdict, "scanerror");
  assert.equal(report.isGap, true);
});

it("keeps a signature when the artifact changes during the scan", posixScanner, async (t) => {
  const project = fixture(t);
  const target = ordinaryArtifact(project.dir);
  const body = [
    "printf '%s' 'ordinary B' > " + shellLiteral(target),
    scannerLine(target, "Fixture-Signature FOUND"),
    "exit 1",
  ].join("\n");
  const { run, report } = await scanArtifact(project, [target], body);
  assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
  assert.equal(report.verdict, "malicious");
  assert.equal(report.evidenceStatus, "partial");
  assert.deepEqual(report.signatures, ["Fixture-Signature"]);
});
