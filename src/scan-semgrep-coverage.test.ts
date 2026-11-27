import assert from "node:assert/strict";
import { existsSync, mkdtempSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { collectSemgrepReports, runSemgrepWithCoverage } from "./scan-semgrep-coverage.js";
import { readSemgrepReport } from "./semgrep-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const native = {
  results: [
    {
      check_id: "fixture-rule",
      path: "source.py",
      start: { line: 2 },
      extra: { severity: "ERROR", lines: "should not appear in a fallback" },
    },
  ],
  errors: [],
  paths: { scanned: ["source.py"] },
};

function sarif(line: number, score: string) {
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Semgrep OSS" } },
        results: [
          {
            ruleId: "fixture-rule",
            level: "error",
            properties: { "security-severity": score },
            message: { text: "Fixture finding" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "source.py" },
                  region: { startLine: line },
                },
              },
            ],
          },
        ],
      },
    ],
  });
}

it("checks Semgrep files and findings against SARIF from the same process", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-fixture-"));
  try {
    writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
    for (const [line, score] of [
      [2, "8"],
      [1, "8"],
      [2, "2"],
    ] as const) {
      const args = ["scan", "--json", "."];
      let report = "";
      const result = await runSemgrepWithCoverage(root, args, async (actual) => {
        assert.deepEqual(actual.slice(0, -1), [...args, "--sarif-output"]);
        report = actual.at(-1)!;
        if (process.platform !== "win32") assert.equal(statSync(report).mode & 0o777, 0o600);
        writeFileSync(report, sarif(line, score));
        return { ok: true, stdout: JSON.stringify(native) };
      });
      assert.ok(report);
      assert.equal(existsSync(report), false);
      if (line === 2 && score === "8") {
        assert.deepEqual(result.evidence, { status: "complete", fileCount: 1 });
        assert.equal(result.stdout, sarif(line, score));
      } else {
        assert.equal(result.evidence?.status, "partial");
        const parsed = ingestStrict("sarif", result.stdout);
        assert.ok(parsed.ok);
        assert.ok(
          parsed.findings.some((f) => f.severity === "high" && f.detail.includes("source.py:2")),
        );
        assert.doesNotMatch(result.stdout, /should not appear/);
      }
    }
  } finally {
    await rmTemp(root);
  }
});

for (const [kind, source, lines] of [
  ["LF", "value = 1\n", 1],
  ["CRLF", "value = 1\r\nother = 2\r\n", 2],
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

it("retains an invalid native position when paired SARIF omits its line", async (t) => {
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
  assert.equal(result.report.count, 1);
  assert.equal(result.evidence.status, "partial");
  assert.deepEqual(result.report.findingSources, [
    {
      severity: "high",
      evidence: { status: "invalid", reported: [{ file: "source.py", pattern: "fixture-rule" }] },
    },
  ]);
  const imported = ingestStrict("sarif", result.sarif);
  assert.ok(imported.ok);
  assert.equal(imported.findings.length, 1);
  assert.deepEqual(imported.findings[0]?.findingSources, result.report.findingSources);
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

it("does not accept a scanned path outside the requested project", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-out-of-scope-"));
  try {
    const result = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (actual) => {
      writeFileSync(actual.at(-1)!, sarif(2, "8"));
      return {
        ok: true,
        stdout: JSON.stringify({ ...native, paths: { scanned: ["../source.py"] } }),
      };
    });
    assert.equal(result.evidence?.status, "partial");
    assert.match(result.stdout, /Fixture finding/);
  } finally {
    await rmTemp(root);
  }
});

it("shares native scope verification with check and retains the paired SARIF finding", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-shared-scope-"));
  t.after(() => rmTemp(root));
  for (const name of ["source.py", "other.py"]) {
    writeFileSync(join(root, name), "# fixture\nvalue = 1\n");
  }
  const converted = sarif(2, "8");
  const stdout = JSON.stringify({ ...native, paths: { scanned: ["other.py"] } });
  const result = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, converted);
    return { ok: true, stdout };
  });
  const report = readSemgrepReport(stdout, root);
  assert.equal(report.gap, "partial");
  assert.equal(report.count, 1);
  assert.deepEqual(result.evidence, {
    status: "partial",
    reportGap: "partial",
    reason: report.note,
  });
  const parsed = ingestStrict("sarif", result.stdout);
  assert.ok(parsed.ok);
  assert.equal(parsed.findings[0]?.severity, "high");
  assert.deepEqual(parsed.findings[0]?.findingSources, report.findingSources);
  assert.doesNotMatch(result.stdout, /startLine/);
});

it("retains a readable location-less native finding and refuses extra SARIF results", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-extra-"));
  try {
    writeFileSync(join(root, "source.py"), "value = 42\n");
    const [original] = native.results;
    const incomplete = {
      ...original!,
      start: {},
      extra: { severity: "CRITICAL" },
    };
    for (const [results, converted] of [
      [[incomplete], ""],
      [[], sarif(2, "8").replace("source.py", "outside.py")],
    ] as const) {
      const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (actual) => {
        writeFileSync(actual.at(-1)!, converted);
        return { ok: true, stdout: JSON.stringify({ ...native, results }) };
      });
      assert.equal(output.evidence?.status, "partial");
      const parsed = ingestStrict("sarif", output.stdout);
      assert.ok(parsed.ok);
      assert.equal(parsed.findings.length, 1);
      if (results.length) {
        assert.equal(parsed.findings[0]?.severity, "critical");
        assert.match(parsed.findings[0]?.detail ?? "", /source\.py\)/);
      } else {
        assert.match(parsed.findings[0]?.detail ?? "", /\(outside\.py\)/);
        assert.doesNotMatch(output.stdout, /startLine/);
      }
    }
  } finally {
    await rmTemp(root);
  }
});

it("uses the rule default severity and matches a specific column", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-column-"));
  try {
    writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
    const [original] = native.results;
    const results = [{ ...original!, start: { line: 2, col: 2 } }];
    for (const column of [2, 3]) {
      const converted = JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "Semgrep OSS",
                rules: [{ id: "fixture-rule", defaultConfiguration: { level: "error" } }],
              },
            },
            results: [
              {
                ruleId: "fixture-rule",
                message: { text: "Finding with no explicit level" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "./source.py" },
                      region: { startLine: 2, startColumn: column },
                    },
                  },
                ],
              },
            ],
          },
        ],
      });
      const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (actual) => {
        writeFileSync(actual.at(-1)!, converted);
        return { ok: true, stdout: JSON.stringify({ ...native, results }) };
      });
      assert.equal(output.evidence?.status, column === 2 ? "complete" : "partial");
      const parsed = ingestStrict("sarif", output.stdout);
      assert.ok(parsed.ok && parsed.findings.every(({ severity }) => severity === "high"));
    }
  } finally {
    await rmTemp(root);
  }
});

it("keeps invalid native coordinates and safe labels distinct in the SARIF fallback", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-invalid-source-"));
  try {
    writeFileSync(join(root, "source.py"), "value = 42\n");
    const [original] = native.results;
    const invalid = { ...original, start: { line: 0, col: 2 } };
    const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async () => ({
      ok: true,
      stdout: JSON.stringify({ ...native, results: [invalid] }),
    }));
    assert.equal(output.evidence?.status, "partial");
    const parsed = ingestStrict("sarif", output.stdout);
    assert.ok(parsed.ok);
    const [result] = parsed.findings;
    assert.equal(parsed.findings.length, 1);
    assert.equal(result.status, "fail");
    assert.equal(result.severity, "high");
    assert.deepEqual(result.findingSources, [
      {
        severity: "high",
        evidence: { status: "invalid", reported: [{ file: "source.py", pattern: "fixture-rule" }] },
      },
    ]);
    assert.doesNotMatch(output.stdout, /startLine/);
  } finally {
    await rmTemp(root);
  }
});

it("retains a native SARIF-only mark with scanner justification as an active finding", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-marked-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const marked = JSON.parse(sarif(2, "8"));
  marked.runs[0].results[0].suppressions = [
    { kind: "inSource", justification: "This scanner justification is fixture-only text." },
  ];
  marked.runs[0].results[0].message.text = "fixture-only text from source";
  marked.runs[0].results[0].locations[0].physicalLocation.region.snippet = {
    text: "fixture-only text from snippet",
  };
  marked.runs[0].results[0].fingerprints = { stable: "preserve-fixture-identity" };
  const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(marked));
    return { ok: true, stdout: JSON.stringify({ ...native, results: [] }) };
  });
  assert.deepEqual(output.evidence, { status: "complete", fileCount: 1 });
  const parsed = ingestStrict("sarif", output.stdout);
  assert.ok(parsed.ok);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0]?.severity, "high");
  assert.deepEqual(JSON.parse(output.stdout).runs[0].results[0].fingerprints, {
    stable: "preserve-fixture-identity",
  });
  assert.doesNotMatch(output.stdout, /fixture-only text|suppressions/);
  assert.deepEqual(output.reportedMarks, [
    {
      status: "unverified",
      sourceEvidence: {
        status: "located",
        locations: [{ file: "source.py", line: 2, pattern: "fixture-rule" }],
      },
    },
  ]);
});

it("needs explicit companion results and preserves positives from a readable sibling run", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-missing-results-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const converted = JSON.parse(sarif(2, "8"));
  const tool = converted.runs[0].tool;
  for (const invalid of [{ tool }, { tool, results: null }]) {
    const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
      writeFileSync(
        args.at(-1)!,
        JSON.stringify({ ...converted, runs: [invalid, ...converted.runs] }),
      );
      return { ok: true, stdout: JSON.stringify(native), exitCode: 0 };
    });
    assert.equal(output.process.exitCode, 0);
    assert.equal(output.evidence.status, "partial");
    assert.equal(output.report.gap, "partial");
    assert.equal(output.report.count, 1);
    const parsed = ingestStrict("sarif", output.sarif);
    assert.ok(parsed.ok && parsed.findings.length === 1);
  }
});

it("keeps mismatched occurrence spans separate", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-span-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const converted = JSON.parse(sarif(2, "8"));
  const [original] = native.results;
  const results = [{ ...original, start: { line: 2, col: 1 }, end: { line: 2, col: 5 } }];
  const region = converted.runs[0].results[0].locations[0].physicalLocation.region;
  for (const endColumn of [5, 4]) {
    Object.assign(region, { startColumn: 1, endLine: 2, endColumn });
    const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
      writeFileSync(args.at(-1)!, JSON.stringify(converted));
      return { ok: true, stdout: JSON.stringify({ ...native, results }) };
    });
    const matched = endColumn === 5;
    assert.equal(output.evidence.status, matched ? "complete" : "partial");
    assert.equal(output.report.count, matched ? 1 : 2);
  }
});

it("recovers source findings from readable rows when SARIF structural metadata is damaged", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-recover-rows-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const converted = JSON.parse(sarif(2, "8"));
  const [result] = converted.runs[0].results;
  const marked = { ...result, message: { text: 23 }, suppressions: [{ kind: "inSource" }] };
  converted.runs[0].results = [result, marked];
  converted.runs[0].tool.driver.rules = [{ id: 23 }];
  const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(converted));
    return { ok: true, stdout: JSON.stringify(native) };
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 2);
  const findings = ingestStrict("sarif", output.sarif);
  assert.ok(findings.ok);
  assert.equal(findings.findings.length, 2);
  assert.ok(findings.findings.every((item) => item.sourceEvidence?.status === "located"));
});

it("reconciles duplicate raw occurrences before generic SARIF collapses their fingerprint", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-duplicate-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const converted = JSON.parse(sarif(2, "8"));
  const [result] = converted.runs[0].results;
  const identified = { ...result, fingerprints: { stable: "fixture-fingerprint" } };
  converted.runs[0].results = [identified, identified];
  const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(converted));
    return {
      ok: true,
      stdout: JSON.stringify({ ...native, results: [...native.results, ...native.results] }),
    };
  });
  assert.deepEqual(output.evidence, { status: "complete", fileCount: 1 });
  const parsed = ingestStrict("sarif", output.stdout);
  assert.ok(parsed.ok);
  assert.equal(parsed.findings.length, 1);
  assert.deepEqual(JSON.parse(output.stdout).runs[0].results, [identified, identified]);
});
