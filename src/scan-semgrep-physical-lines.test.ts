import assert from "node:assert/strict";
import { mkdtempSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { native, sarif } from "./scan-semgrep-coverage.test-support.js";
import { collectSemgrepReports } from "./scan-semgrep-coverage.js";
import { readSemgrepReport } from "./semgrep-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

for (const [kind, source, lines] of [
  ["LF", "value = 1\n", 1],
  ["CRLF", "value = 1\r\nother = 2\r\n", 2],
  ["bare CR", "value = 1\rother = 2\r", 1],
  ["no final newline", "value = 1\nother = 2", 2],
  ["blank lines", "\n\n", 2],
  ["empty file", "", 0],
] as const) {
  it(`binds a paired Semgrep finding to a physical line in ${kind}`, async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-semgrep-physical-line-"));
    t.after(() => rmTemp(root));
    writeFileSync(join(root, "source.py"), source);
    for (const line of lines ? [lines, lines + 1] : [1]) {
      const document = {
        ...native,
        results: [{ ...native.results[0]!, start: { line } }],
      };
      const result = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
        writeFileSync(args.at(-1)!, sarif(line, "8"));
        return { ok: true, stdout: JSON.stringify(document) };
      });
      const physical = line <= lines;
      const evidence = physical
        ? { status: "located", locations: [{ file: "source.py", line, pattern: "fixture-rule" }] }
        : { status: "invalid", reported: [{ file: "source.py", pattern: "fixture-rule" }] };
      assert.equal(result.report.count, 1);
      assert.equal(result.report.blocking, true);
      assert.equal(result.report.gap, physical ? undefined : "partial");
      assert.equal(result.evidence.status, physical ? "complete" : "partial");
      assert.deepEqual(result.report.findingSources, [{ severity: "high", evidence }]);
      const imported = ingestStrict("sarif", result.sarif);
      assert.ok(imported.ok);
      assert.equal(imported.findings.length, 1);
      const finding = imported.findings[0]!;
      if (physical) assert.deepEqual(finding.sourceEvidence, evidence);
      else {
        assert.equal(finding.sourceEvidence?.status, "missing");
        assert.deepEqual(finding.findingSources, result.report.findingSources);
      }
    }
  });
}

it("keeps an invalid native position distinct from a missing SARIF line", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-missing-line-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 1\n");
  const document = { ...native, results: [{ ...native.results[0]!, start: { line: 0 } }] };
  const sidecar = JSON.parse(sarif(1, "8"));
  delete sidecar.runs[0].results[0].locations[0].physicalLocation.region;
  const result = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(sidecar));
    return { ok: true, stdout: JSON.stringify(document) };
  });
  assert.equal(result.report.count, 2);
  assert.equal(result.evidence.status, "partial");
  const invalid = {
    severity: "high",
    evidence: { status: "invalid", reported: [{ file: "source.py", pattern: "fixture-rule" }] },
  };
  assert.ok(result.report.findingSources?.some((finding) => finding.evidence.status === "missing"));
  assert.deepEqual(
    result.report.findingSources?.filter((finding) => finding.evidence.status === "invalid"),
    [invalid],
  );
  const imported = ingestStrict("sarif", result.sarif);
  assert.ok(imported.ok);
  assert.equal(imported.findings.length, 2);
  assert.ok(
    imported.findings.some((finding) =>
      finding.findingSources?.some(({ evidence }) => evidence.status === "invalid"),
    ),
  );
});

it("keeps Semgrep findings when source reads reach the file or scan limit", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-source-limit-"));
  t.after(() => rmTemp(root));
  const limit = 8 * 1024 * 1024;
  const inputs = [limit + 1, ...Array<number>(8).fill(limit - 1), 10];
  const results = inputs.map((size, index) => {
    const path = `file-${index}.py`;
    writeFileSync(join(root, path), "value = 1\n");
    truncateSync(join(root, path), size);
    return { ...native.results[0]!, path, start: { line: 1 } };
  });
  const report = readSemgrepReport(
    JSON.stringify({ ...native, results, paths: { scanned: results.map(({ path }) => path) } }),
    root,
  );
  assert.equal(report.count, results.length);
  assert.equal(report.gap, "partial");
  assert.deepEqual(
    report.findingSources?.map(({ evidence }) => evidence.status),
    ["invalid", ...Array<string>(8).fill("located"), "invalid"],
  );
});

it("keeps the active mark when the source shrinks during a paired scan", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-source-shrank-"));
  t.after(() => rmTemp(root));
  const file = join(root, "source.py");
  writeFileSync(file, "value = 1\nother = 2\n");
  const sidecar = JSON.parse(sarif(2, "8"));
  sidecar.runs[0].results[0].suppressions = [{ kind: "inSource" }];
  const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(sidecar));
    writeFileSync(file, "value = 1\n");
    return { ok: true, stdout: JSON.stringify({ ...native, results: [] }) };
  });
  const labels = { file: "source.py", pattern: "fixture-rule" };
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.equal(output.report.blocking, true);
  assert.deepEqual(output.report.findingSources, [
    { severity: "high", evidence: { status: "invalid", reported: [labels] } },
  ]);
  assert.deepEqual(output.process.reportedMarks, [
    { status: "unverified", sourceEvidence: { status: "missing", reported: [labels] } },
  ]);
});

it("keeps the valid location beside a stale line in the same file", (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-sibling-line-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 1\n");
  const results = [2, 1].map((line) => ({
    ...native.results[0]!,
    start: { line },
    extra: { severity: line === 2 ? "CRITICAL" : "WARNING" },
  }));
  const report = readSemgrepReport(JSON.stringify({ ...native, results }), root);
  assert.equal(report.gap, "partial");
  assert.equal(report.count, 2);
  assert.equal(report.blocking, true);
  assert.deepEqual(
    report.findingSources?.map(({ severity, evidence }) => [severity, evidence.status]),
    [
      ["critical", "invalid"],
      ["medium", "located"],
    ],
  );
});
