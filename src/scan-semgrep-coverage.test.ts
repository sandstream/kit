import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { collectSemgrepReports, runSemgrepWithCoverage } from "./scan-semgrep-coverage.js";
import { readSemgrepReport } from "./semgrep-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { native, sarif } from "./scan-semgrep-coverage.test-support.js";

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

it("keeps omitted and invalid native coordinates distinct in the SARIF fallback", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-source-label-"));
  try {
    writeFileSync(join(root, "source.py"), "value = 42\n");
    const [original] = native.results;
    const cases = [
      { start: undefined, status: "missing" },
      { start: { line: 0, col: 2 }, status: "invalid" },
    ];
    for (const { start, status } of cases) {
      const row = { ...original, start };
      const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async () => ({
        ok: true,
        stdout: JSON.stringify({ ...native, results: [row] }),
      }));
      assert.equal(output.evidence?.status, "partial");
      const parsed = ingestStrict("sarif", output.stdout);
      assert.ok(parsed.ok);
      const [result] = parsed.findings;
      assert.equal(parsed.findings.length, 1);
      assert.equal(result.status, "fail");
      assert.equal(result.severity, "high");
      const evidence = { status, reported: [{ file: "source.py", pattern: "fixture-rule" }] };
      if (status === "missing") {
        assert.deepEqual(result.sourceEvidence, evidence);
      } else {
        assert.deepEqual(result.findingSources, [{ severity: "high", evidence }]);
      }
      assert.doesNotMatch(output.stdout, /startLine/);
    }
  } finally {
    await rmTemp(root);
  }
});

it("claims the valid SARIF sibling once and keeps the invalid native finding", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-mixed-source-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const [original] = native.results;
  const results = [original, { ...original, start: { line: 0 } }];
  const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, sarif(2, "8"));
    return { ok: true, stdout: JSON.stringify({ ...native, results }) };
  });

  assert.equal(output.evidence?.status, "partial");
  const parsed = ingestStrict("sarif", output.stdout);
  assert.ok(parsed.ok);
  assert.equal(parsed.findings.length, 2);
  const [located, unlocated] = parsed.findings;
  assert.deepEqual(located.sourceEvidence, {
    status: "located",
    locations: [{ file: "source.py", line: 2, pattern: "fixture-rule" }],
  });
  assert.deepEqual(unlocated.findingSources, [
    {
      severity: "high",
      evidence: { status: "invalid", reported: [{ file: "source.py", pattern: "fixture-rule" }] },
    },
  ]);
});

type Line = { line: number; nosemgrep?: boolean; json?: boolean; sarif?: boolean; column?: number };

/** Semgrep 1.184.0 output for `eval` at each line: SARIF keeps `nosemgrep` lines, JSON drops them. */
function semgrepPair(lines: readonly Line[]) {
  const results = lines
    .filter(({ sarif }) => sarif ?? true)
    .map(({ line, nosemgrep, column }) => ({
      fingerprints: { "matchBasedId/v1": "requires login" },
      ruleId: "no-eval",
      message: { text: "eval is dangerous" },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: "src/a.js", uriBaseId: "%SRCROOT%" },
            region: { startLine: line, startColumn: column ?? 1 },
          },
        },
      ],
      ...(nosemgrep ? { suppressions: [{ kind: "inSource" }] } : {}),
    }));
  const rules = [{ id: "no-eval", defaultConfiguration: { level: "error" } }];
  const rows = lines
    .filter(({ nosemgrep, json }) => json ?? !nosemgrep)
    .map(({ line }) => ({
      check_id: "no-eval",
      path: "src/a.js",
      start: { line, col: 1 },
      extra: { severity: "ERROR", fingerprint: "requires login", lines: "requires login" },
    }));
  return {
    sarif: JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "Semgrep OSS", rules } }, results }],
    }),
    json: JSON.stringify({ results: rows, errors: [], paths: { scanned: ["src/a.js"] } }),
  };
}

it("reconciles Semgrep results one by one, not by count", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-identity-"));
  try {
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "a.js"), "eval(a);\neval(b);\neval(c);\n");
    const cases: [string, Line[], string?][] = [
      ["two lines of one rule", [{ line: 1 }, { line: 2 }], "complete"],
      ["a nosemgrep line", [{ line: 1, nosemgrep: true }, { line: 2 }], "complete"],
      ["a result missing from SARIF", [{ line: 1 }, { line: 2, sarif: false }]],
      ["an unsuppressed result missing from JSON", [{ line: 1 }, { line: 2, json: false }]],
      [
        "a suppressed result in JSON only",
        [{ line: 1, nosemgrep: true, json: true, sarif: false }],
      ],
      ["a result at another column", [{ line: 1 }, { line: 2, column: 5 }]],
    ];
    for (const [name, lines, expected = "partial"] of cases) {
      const { sarif, json } = semgrepPair(lines);
      const output = await runSemgrepWithCoverage(root, ["scan", "--json", "."], async (args) => {
        writeFileSync(args.at(-1)!, sarif);
        return { ok: true, stdout: json };
      });
      assert.equal(output.evidence?.status, expected, name);
      if (expected !== "complete") continue;
      if (lines.some(({ nosemgrep }) => nosemgrep)) {
        const imported = ingestStrict("sarif", output.stdout);
        assert.ok(imported.ok);
        assert.equal(imported.findings.length, 2);
        assert.equal(imported.suppressed, undefined);
        assert.equal(output.reportedMarks?.length, 1);
      } else {
        const original = JSON.parse(sarif).runs[0].results;
        const projected = JSON.parse(output.stdout).runs[0].results;
        assert.deepEqual(
          projected.map(({ ruleId, fingerprints, locations }: (typeof original)[number]) => ({
            ruleId,
            fingerprints,
            ...locations[0].physicalLocation.region,
          })),
          original.map(({ ruleId, fingerprints, locations }: (typeof original)[number]) => ({
            ruleId,
            fingerprints,
            ...locations[0].physicalLocation.region,
          })),
          name,
        );
      }
    }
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

it("keeps a finding on malformed companion marks without losing its valid sibling", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-malformed-mark-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const converted = JSON.parse(sarif(2, "8"));
  const [result] = converted.runs[0].results;
  const malformed = {
    ...result,
    suppressions: [{ kind: { toString: null } }],
  };
  const sibling = {
    ...JSON.parse(sarif(1, "8")).runs[0].results[0],
    suppressions: [{ kind: "inSource" }],
  };
  converted.runs[0].results = [malformed, sibling];
  const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(converted));
    return { ok: true, stdout: JSON.stringify(native) };
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 2);
  assert.equal(output.report.blocking, true);
  assert.equal(output.process.reportedMarks?.length, 1);
});

it("keeps an external report-only mark active without treating it as coverage", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-external-mark-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const marked = JSON.parse(sarif(2, "8"));
  marked.runs[0].results[0].suppressions = [{ kind: "external", status: "accepted" }];
  const output = await collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify(marked));
    return { ok: true, stdout: JSON.stringify({ ...native, results: [] }) };
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.equal(output.report.blocking, true);
  assert.equal(output.process.reportedMarks?.[0]?.status, "unverified");
});

it("keeps a marked finding active when a requested recheck cannot run", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-retained-refusal-"));
  const keys = ["KIT_SEMGREP_REASON_SNAPSHOT", "KIT_READ_ONLY"] as const;
  const previous = keys.map((key) => process.env[key]);
  t.after(() => {
    for (const [index, key] of keys.entries()) {
      if (previous[index] === undefined) delete process.env[key];
      else process.env[key] = previous[index];
    }
    return rmTemp(root);
  });
  process.env.KIT_SEMGREP_REASON_SNAPSHOT = join(root, "unavailable-runtime");
  process.env.KIT_READ_ONLY = "1";
  writeFileSync(join(root, "source.py"), "value = 42\nprint(value)\n");
  const sidecar = JSON.parse(sarif(2, "8"));
  const [finding] = sidecar.runs[0].results;
  finding.suppressions = [{ kind: "inSource" }];
  Object.assign(finding.locations[0].physicalLocation.region, {
    startColumn: 1,
    endLine: 2,
    endColumn: 6,
  });
  const result = await collectSemgrepReports(
    root,
    ["scan", "--config", "./rules.yml", "--json"],
    async (args) => {
      writeFileSync(args.at(-1)!, JSON.stringify(sidecar));
      return { ok: true, exitCode: 0, stdout: JSON.stringify({ ...native, results: [] }) };
    },
  );
  assert.equal(result.report.gap, undefined);
  assert.equal(result.report.count, 1);
  assert.equal(result.report.blocking, true);
  assert.deepEqual(result.process.reportedMarks, [
    {
      status: "unverified",
      sourceEvidence: {
        status: "located",
        locations: [{ file: "source.py", line: 2, pattern: "fixture-rule" }],
      },
      reasonEvidence: { status: "unverified", cause: "unsupported-profile" },
    },
  ]);
});
