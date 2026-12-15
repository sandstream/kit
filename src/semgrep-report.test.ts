import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import type { JsonCheck } from "./cli-checks-shared.js";
import { runCli } from "./cli-run.test-support.js";
import { makeFixture, toml, tool } from "./commands/scan.test-support.js";
import { readSemgrepReport } from "./semgrep-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const clean = { results: [], errors: [], paths: { scanned: ["sample.js"] } };
const noTargets = { ...clean, paths: { scanned: [] } };
const finding = (severity: string) => ({
  check_id: "sample-rule",
  path: "sample.js",
  extra: { severity },
});

it("requires Semgrep results, errors and scanned-path arrays", () => {
  assert.equal(readSemgrepReport("").gap, "missing");
  assert.equal(readSemgrepReport('{"results":[').gap, "malformed");
  const malformed = [
    {},
    { ...clean, results: {} },
    { ...clean, errors: null },
    { ...clean, paths: {} },
  ];
  for (const report of malformed) {
    assert.equal(readSemgrepReport(JSON.stringify(report)).gap, "malformed");
  }
  assert.equal(readSemgrepReport(JSON.stringify(noTargets)).gap, "missing");
  const badPaths = { ...clean, paths: { scanned: ["sample.js", " "] } };
  assert.equal(readSemgrepReport(JSON.stringify(badPaths)).gap, "partial");
});

it("keeps duplicate results and skipped rules from establishing a clean scan", () => {
  const overwritten = '{"results":[{}],"results":[],"errors":[],"paths":{"scanned":["sample.js"]}}';
  assert.equal(readSemgrepReport(overwritten).gap, "malformed");
  const skipped = { ...clean, skipped_rules: [{ rule_id: "another-rule" }] };
  assert.equal(readSemgrepReport(JSON.stringify(skipped)).gap, "partial");
});

it("retains valid findings when other records or coverage data are invalid", () => {
  const results = [
    { ...finding("ERROR"), start: { line: 7 } },
    null,
    finding("WARNING"),
    { extra: { severity: "ERROR" } },
  ];
  const partial = readSemgrepReport(JSON.stringify({ ...clean, results }));
  assert.equal(partial.gap, "partial");
  assert.equal(partial.count, 2);
  assert.equal(partial.blocking, true);
  assert.deepEqual(partial.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "sample.js", line: 7, pattern: "sample-rule" }],
      },
    },
    {
      severity: "medium",
      evidence: { status: "missing", reported: [{ file: "sample.js", pattern: "sample-rule" }] },
    },
  ]);
  const malformed = readSemgrepReport(JSON.stringify({ results }));
  assert.equal(malformed.gap, "malformed");
  assert.equal(malformed.count, 2);
});

it("keeps a finding with an invalid Semgrep start field", () => {
  const results = [{ ...finding("ERROR"), start: 7 }];
  const report = readSemgrepReport(JSON.stringify({ ...clean, results }));
  assert.equal(report.count, 1);
  assert.equal(report.blocking, true);
  assert.deepEqual(report.findingSources, [
    {
      severity: "high",
      evidence: { status: "invalid", reported: [{ file: "sample.js", pattern: "sample-rule" }] },
    },
  ]);
});

it("distinguishes absent and invalid Semgrep coordinates without discarding safe labels", () => {
  const starts = [undefined, {}, { line: 0 }, { line: "3" }, 3, null];
  const results = starts.map((start) => ({ ...finding("WARNING"), start }));
  const report = readSemgrepReport(JSON.stringify({ ...clean, results }));
  assert.equal(report.count, starts.length);
  assert.equal(report.blocking, false);
  assert.equal(report.gap, undefined);
  assert.deepEqual(
    report.findingSources,
    ["missing", "missing", "invalid", "invalid", "invalid", "invalid"].map((status) => ({
      severity: "medium",
      evidence: { status, reported: [{ file: "sample.js", pattern: "sample-rule" }] },
    })),
  );
});

it("keeps only labels that pass validation when a Semgrep coordinate cannot be used", () => {
  const results = [
    { ...finding("ERROR"), path: "sample\n.js", start: { line: 7 } },
    { ...finding("WARNING"), check_id: "sample\n-rule" },
  ];
  const report = readSemgrepReport(JSON.stringify({ ...clean, results }));
  assert.equal(report.count, 2);
  assert.equal(report.blocking, true);
  assert.deepEqual(report.findingSources, [
    { severity: "high", evidence: { status: "invalid", reported: [{ pattern: "sample-rule" }] } },
    { severity: "medium", evidence: { status: "invalid", reported: [{ file: "sample.js" }] } },
  ]);
});

it("recognizes native severity names and excludes informational findings from the gate count", () => {
  const results = ["LOW", "INFO", "MEDIUM", "HIGH", "CRITICAL"].map(finding);
  const report = readSemgrepReport(JSON.stringify({ ...clean, results }));
  assert.equal(report.gap, undefined);
  assert.equal(report.count, 3);
  assert.equal(report.blocking, true);
});

it("binds scoped native paths, including an in-project absolute path", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-scoped-"));
  t.after(() => rmTemp(root));
  const file = join(root, "sample.js");
  writeFileSync(file, "// fixture\nconst value = 1;\n");
  for (const path of ["sample.js", "./sample.js", file, realpathSync(file)]) {
    const { gap, scanned, findingSources } = readSemgrepReport(
      JSON.stringify({
        ...clean,
        paths: { scanned: [path, path] },
        results: [{ ...finding("ERROR"), path, start: { line: 2 } }],
      }),
      root,
    );
    assert.equal(gap, undefined);
    assert.equal(scanned, 1);
    assert.deepEqual(findingSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [{ file: "sample.js", line: 2, pattern: "sample-rule" }],
        },
      },
    ]);
  }
});

it("keeps observed scope disputes and missing coordinates visible without certifying them", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-scope-gap-"));
  t.after(() => rmTemp(root));
  for (const file of ["sample.js", "other.js"]) writeFileSync(join(root, file), "// fixture\n");
  const result = readSemgrepReport(
    JSON.stringify({
      ...clean,
      results: [{ ...finding("ERROR"), path: "other.js", start: { line: 1 } }, finding("WARNING")],
    }),
    root,
  );
  assert.equal(result.gap, "partial");
  assert.equal(result.count, 2);
  assert.equal(result.blocking, true);
  assert.deepEqual(result.findingSources, [
    {
      severity: "high",
      evidence: { status: "invalid", reported: [{ file: "other.js", pattern: "sample-rule" }] },
    },
    {
      severity: "medium",
      evidence: { status: "missing", reported: [{ file: "sample.js", pattern: "sample-rule" }] },
    },
  ]);
});

it("does not certify invented targets or convert unsupported formats to scope gaps", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-scope-absent-"));
  t.after(() => rmTemp(root));
  const absent = readSemgrepReport(JSON.stringify(clean), root);
  assert.equal(absent.gap, "partial");
  assert.equal(absent.scanned, 0);
  assert.equal(
    readSemgrepReport(JSON.stringify({ version: "2.1.0", runs: [] }), root).gap,
    "unsupported",
  );
});

it("rejects foreign, traversal, missing and directory targets without claiming a clean scan", (t) => {
  const base = mkdtempSync(join(tmpdir(), "kit-semgrep-target-shape-"));
  t.after(() => rmTemp(base));
  const root = join(base, "repo");
  mkdirSync(root);
  mkdirSync(join(root, "dir"));
  writeFileSync(join(root, "sample.js"), "// fixture\n");
  const outside = join(base, "sample.js");
  writeFileSync(outside, "// fixture outside the target\n");
  for (const path of [
    outside,
    "../sample.js",
    "dir/../sample.js",
    "missing.js",
    "dir",
    "C:sample.js",
    "file:sample.js",
    ...(process.platform === "win32" ? [] : ["C:\\sample.js", ".\\sample.js"]),
  ]) {
    const report = readSemgrepReport(
      JSON.stringify({ ...clean, paths: { scanned: [path] } }),
      root,
    );
    assert.equal(report.gap, "partial", path);
    assert.equal(report.scanned, 0, path);
  }
  const unsafe = [outside, "../sample.js", "file:sample.js"].map((path) => ({
    ...finding("ERROR"),
    path,
    start: { line: 1 },
  }));
  const report = readSemgrepReport(JSON.stringify({ ...clean, results: unsafe }), root);
  assert.equal(report.gap, "partial");
  assert.equal(report.blocking, true);
  assert.deepEqual(
    report.findingSources,
    unsafe.map(() => ({
      severity: "high",
      evidence: { status: "invalid", reported: [{ pattern: "sample-rule" }] },
    })),
  );
});

it("requires both the named and resolved scan targets to belong to the project", (t) => {
  if (process.platform === "win32") {
    t.skip("creating symlinks may require privileges on Windows");
    return;
  }
  const base = mkdtempSync(join(tmpdir(), "kit-semgrep-scope-link-"));
  t.after(() => rmTemp(base));
  const root = join(base, "repo");
  mkdirSync(root);
  const local = join(root, "sample.js");
  const outside = join(base, "outside.js");
  const outsideAlias = join(base, "outside-alias.js");
  writeFileSync(local, "// fixture\n");
  writeFileSync(outside, "// fixture outside the target\n");
  symlinkSync(local, outsideAlias);
  symlinkSync(outside, join(root, "external-link.js"));
  symlinkSync(local, join(root, "local-link.js"));
  for (const path of [outsideAlias, "external-link.js"]) {
    const report = readSemgrepReport(
      JSON.stringify({ ...clean, paths: { scanned: [path] } }),
      root,
    );
    assert.equal(report.gap, "partial", path);
    assert.equal(report.scanned, 0, path);
  }
  const alias = join(base, "checkout-alias");
  symlinkSync(root, alias);
  const report = readSemgrepReport(
    JSON.stringify({ ...clean, paths: { scanned: ["sample.js", join(alias, "local-link.js")] } }),
    alias,
  );
  assert.equal(report.gap, undefined);
  assert.equal(report.scanned, 1);
});

const posix = { skip: process.platform === "win32" ? "scanner fixture uses POSIX shell" : false };

function sarifEnvelope(results: object[]): object {
  return { version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep OSS" } }, results }] };
}

function pairedFixture(report: object): object {
  const { results } = report as {
    results?: Array<ReturnType<typeof finding> & { start?: { line?: number; col?: number } }>;
  };
  return sarifEnvelope(
    (results ?? [])
      .filter((row) => row?.check_id && row.path)
      .map((row) => ({
        ruleId: row.check_id,
        level: row.extra.severity === "WARNING" ? "warning" : "error",
        message: { text: "Inert report fixture" },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: row.path },
              ...(row.start && {
                region: { startLine: row.start.line, startColumn: row.start.col },
              }),
            },
          },
        ],
      })),
  );
}

function shellJson(report: object): string {
  return `'${JSON.stringify(report).replaceAll("'", "'\\''")}'`;
}

async function checkWithSemgrep(
  t: TestContext,
  report: object,
  options: { exit?: number; lenient?: true; missingConfig?: true; sarif?: object | null } = {},
) {
  const fixture = makeFixture();
  t.after(() => rmTemp(fixture.dir));
  toml(fixture, "version = 1\n[memory]\ntrack_findings = false\n");
  writeFileSync(join(fixture.dir, "sample.js"), "// fixture\nconst value = 1;\n");
  const paired = options.sarif === undefined ? pairedFixture(report) : options.sarif;
  const sidecar = paired
    ? `while [ "$#" -gt 0 ]; do
  if [ "$1" = "--sarif-output" ]; then
    shift
    printf '%s\\n' ${shellJson(paired)} > "$1"
    break
  fi
  shift
done\n`
    : "";
  tool(
    fixture,
    "semgrep",
    `${sidecar}printf '%s\\n' ${shellJson(report)}\nexit ${options.exit ?? 0}`,
  );
  const flags = options.lenient ? ["--lenient"] : [];
  const run = await runCli(
    ["check", "--category", "security", "--json", "--no-auto-install", ...flags],
    fixture.dir,
    {
      PATH: fixture.bin,
      HOME: fixture.dir,
      USERPROFILE: fixture.dir,
      KIT_ADVISORIES: "0",
      KIT_AIRGAP: "1",
      KIT_AUDIT_ANCHOR: "0",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_BUMBLEBEE: "0",
      KIT_CI_LENIENT: "",
      KIT_CI_STRICT: "",
      KIT_SEMGREP_CONFIG: options.missingConfig ? "./missing-rules.yml" : "./rules.yml",
    },
  );
  assert.ok(run.stdout.startsWith("{"), run.stdout + run.stderr);
  const out = JSON.parse(run.stdout) as { checks: JsonCheck[] };
  const row = out.checks.find((check) => check.name === "semgrep SAST");
  assert.ok(row, "missing Semgrep check row");
  return { row, exit: run.exitCode };
}

it("rejects the missing-rules report on the default CLI path", posix, async (t) => {
  const report = { ...noTargets, errors: [{ code: 2, type: "SemgrepError" }] };
  const { row, exit } = await checkWithSemgrep(t, report, { exit: 7, missingConfig: true });
  assert.equal(exit, 1);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "unavailable");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.match(row.detail, /exit code 7/);
});

it("accepts a successful empty Semgrep report with scanned files", posix, async (t) => {
  const { row } = await checkWithSemgrep(t, clean);
  assert.equal(row.status, "pass");
  assert.equal(row.evidenceStatus, "complete-empty");
  assert.equal(row.didNotRun, undefined);
  assert.match(row.detail, /1 scanned file/);
});

it(
  "retains a Semgrep finding and its report-only labels when coordinates are missing",
  posix,
  async (t) => {
    const report = { ...clean, results: [finding("ERROR")] };
    const { row } = await checkWithSemgrep(t, report);
    assert.equal(row.status, "fail");
    assert.equal(row.hasFindings, true);
    assert.equal(row.evidenceStatus, "partial");
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: { status: "missing", reported: [{ file: "sample.js", pattern: "sample-rule" }] },
      },
    ]);
  },
);

it(
  "keeps a Semgrep finding with a position after the file ends in check JSON",
  posix,
  async (t) => {
    const report = { ...clean, results: [{ ...finding("ERROR"), start: { line: 3 } }] };
    const { row, exit } = await checkWithSemgrep(t, report, { lenient: true });
    assert.equal(exit, 1);
    assert.equal(row.status, "fail");
    assert.equal(row.evidenceStatus, "partial");
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: { status: "invalid", reported: [{ file: "sample.js", pattern: "sample-rule" }] },
      },
    ]);
  },
);

it(
  "keeps verified extra Semgrep positions and marks an invalid extra partial in check JSON",
  posix,
  async (t) => {
    const report = { ...clean, results: [{ ...finding("ERROR"), start: { line: 2 } }] };
    const sarif = sarifEnvelope([
      {
        ruleId: "sample-rule",
        level: "error",
        message: { text: "Ordinary fixture finding" },
        locations: [2, 1, 3].map((startLine) => ({
          physicalLocation: { artifactLocation: { uri: "sample.js" }, region: { startLine } },
        })),
      },
    ]);
    const { row, exit } = await checkWithSemgrep(t, report, { lenient: true, sarif });
    const labels = { file: "sample.js", pattern: "sample-rule" };
    assert.equal(exit, 1);
    assert.equal(row.evidenceStatus, "partial");
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [2, 1].map((line) => ({ ...labels, line })),
          reported: [labels],
        },
      },
      { severity: "high", evidence: { status: "invalid", reported: [labels] } },
    ]);
  },
);

it(
  "keeps a Semgrep-reported suppression active when its reason has no verified authority",
  posix,
  async (t) => {
    const sarif = sarifEnvelope([
      {
        ruleId: "sample-rule",
        level: "error",
        message: { text: "Inert marked observation" },
        suppressions: [{ kind: "inSource", justification: "Report-only fixture reason" }],
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: "sample.js" },
              region: { startLine: 2, startColumn: 1 },
            },
          },
        ],
      },
    ]);
    const { row, exit } = await checkWithSemgrep(t, clean, { sarif });
    assert.equal(exit, 1);
    assert.equal(row.status, "fail");
    assert.equal(row.evidenceStatus, "complete");
    assert.equal(row.hasFindings, true);
    assert.match(row.detail, /unverified suppression/);
    assert.doesNotMatch(JSON.stringify(row), /Report-only fixture reason/);
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [{ file: "sample.js", line: 2, pattern: "sample-rule" }],
        },
      },
    ]);
    assert.deepEqual(row.reportedMarks, [
      {
        status: "unverified",
        sourceEvidence: {
          status: "located",
          locations: [{ file: "sample.js", line: 2, pattern: "sample-rule" }],
        },
      },
    ]);
  },
);

it("does not establish a clean Semgrep check without the paired report", posix, async (t) => {
  const { row, exit } = await checkWithSemgrep(t, clean, { sarif: null });
  assert.equal(exit, 1);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.scanIncomplete, true);
});

it("marks an exit-zero Semgrep report with scan errors as incomplete", posix, async (t) => {
  const report = { ...clean, errors: [{ code: 3, type: "Syntax error" }] };
  const { row } = await checkWithSemgrep(t, report);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.match(row.detail, /1 scan error/);
});

it(
  "retains a scoped-report disagreement without claiming a physical line in check JSON",
  posix,
  async (t) => {
    const report = {
      ...clean,
      results: [{ ...finding("ERROR"), path: "another.js", start: { line: 1 } }],
    };
    const { row, exit } = await checkWithSemgrep(t, report, { lenient: true });
    assert.equal(exit, 1);
    assert.equal(row.status, "fail");
    assert.equal(row.evidenceStatus, "partial");
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: { status: "invalid", reported: [{ file: "another.js", pattern: "sample-rule" }] },
      },
    ]);
  },
);

it(
  "keeps a valid blocking finding from an incomplete Semgrep run in lenient mode",
  posix,
  async (t) => {
    const report = { ...noTargets, results: [null, finding("ERROR")] };
    const { row, exit } = await checkWithSemgrep(t, report, { exit: 2, lenient: true });
    assert.equal(exit, 1);
    assert.equal(row.status, "fail");
    assert.equal(row.severity, "high");
    assert.equal(row.didNotRun, true);
    assert.equal(row.hasFindings, true);
    assert.equal(row.scanIncomplete, true);
    assert.equal(row.evidenceStatus, "partial");
    assert.match(row.detail, /1 security finding.*exit code 2/);
  },
);
