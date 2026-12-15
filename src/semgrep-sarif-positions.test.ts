import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import type { SourceEvidence } from "./reported-source-evidence.js";
import {
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
  SARIF_SOURCE_PATTERN_PROPERTY,
} from "./sarif-source-evidence.js";
import { collectSemgrepReports } from "./scan-semgrep-coverage.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const rule = "example.rule";
const primary = { file: "source.py", line: 2, pattern: rule };
const secondary = { file: "other source.py", line: 1, pattern: rule };

function position(
  artifactLocation: { uri?: string; index?: number; uriBaseId?: string },
  startLine: number,
) {
  return { physicalLocation: { artifactLocation, region: { startLine } } };
}

async function observe(t: TestContext, row: object, nativeLine: number | null = 2) {
  const root = mkdtempSync(join(tmpdir(), "kit-semgrep-positions-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, primary.file), "first = 1\nsecond = 2\n");
  writeFileSync(join(root, secondary.file), "value = 42\n");
  writeFileSync(join(root, "outside-inventory.py"), "value = 42\n");
  const result = { ruleId: rule, level: "error", message: { text: "Ordinary finding" }, ...row };
  const runs = [
    {
      tool: { driver: { name: "Semgrep OSS", rules: [{ id: rule }] } },
      artifacts: [{ location: { uri: "other%20source.py" } }, { location: { uri: "source.py" } }],
      results: [result],
    },
  ];
  const native = {
    results:
      nativeLine === null
        ? []
        : [
            {
              check_id: rule,
              path: primary.file,
              start: { line: nativeLine },
              extra: { severity: "ERROR" },
            },
          ],
    errors: [],
    paths: { scanned: [primary.file, secondary.file] },
  };
  return collectSemgrepReports(root, ["scan", "--json", "."], async (args) => {
    writeFileSync(args.at(-1)!, JSON.stringify({ version: "2.1.0", runs }));
    return { ok: true, stdout: JSON.stringify(native) };
  });
}

function lines(evidence: SourceEvidence | undefined) {
  return evidence?.status === "located" ? evidence.locations : [];
}

function imported(report: string) {
  const parsed = ingestStrict("sarif", report);
  assert.ok(parsed.ok);
  assert.equal(parsed.findings.length, 1);
  return parsed.findings[0]!;
}

it("retains verified direct and indexed positions under one occurrence", async (t) => {
  const output = await observe(t, {
    ruleId: undefined,
    ruleIndex: 0,
    locations: [
      position({ index: 1 }, 2),
      position({ index: 0 }, 1),
      position({ uri: primary.file }, 1),
    ],
  });
  assert.deepEqual(output.evidence, { status: "complete", fileCount: 2 });
  assert.equal(output.report.count, 1);
  const expected = [primary, secondary, { ...primary, line: 1 }];
  assert.deepEqual(lines(output.report.findingSources?.[0]?.evidence), expected);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), expected);
});

it("marks inconsistent artifact references partial and keeps a verified direct position", async (t) => {
  const output = await observe(t, {
    locations: [position({ uri: primary.file }, 2), position({ uri: secondary.file, index: 1 }, 1)],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [primary, secondary]);
});

it("keeps verified positions and labels the rejected extra locations", async (t) => {
  const output = await observe(t, {
    locations: [
      position({ uri: primary.file }, 2),
      position({ index: 0 }, 4),
      position({ uri: "outside-inventory.py" }, 1),
      position({ index: 0 }, 1),
    ],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.gap, "partial");
  assert.equal(output.report.count, 1);
  const found = imported(output.sarif);
  assert.deepEqual(lines(found.sourceEvidence), [primary, secondary]);
  assert.deepEqual(lines(output.report.findingSources?.[0]?.evidence), [primary, secondary]);
  const invalid = {
    severity: "high",
    evidence: {
      status: "invalid",
      reported: [
        { file: secondary.file, pattern: rule },
        { file: "outside-inventory.py", pattern: rule },
      ],
    },
  };
  assert.deepEqual(found.findingSources, [invalid]);
  assert.deepEqual(output.report.findingSources?.[1], invalid);
});

it("derives positions from local evidence despite scanner-specific properties", async (t) => {
  const claimed = {
    status: "located",
    locations: [{ file: primary.file, line: 72, pattern: rule }],
  };
  const output = await observe(t, {
    properties: {
      [SARIF_FINDING_SOURCES_PROPERTY]: [{ evidence: claimed }],
      [SARIF_REPORTED_SOURCES_PROPERTY]: [{ file: "scanner-only.py" }],
    },
    locations: [
      {
        ...position({ uri: primary.file }, 2),
        properties: { [SARIF_SOURCE_PATTERN_PROPERTY]: "scanner-only.rule" },
      },
    ],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  const found = imported(output.sarif);
  assert.deepEqual(found.sourceEvidence, { status: "located", locations: [primary] });
  assert.equal(found.findingSources, undefined);
  assert.doesNotMatch(output.sarif, /scanner-only|\b72\b/);
});

it("keeps a verified extra position on an unverified mark without exposing its reason", async (t) => {
  const output = await observe(
    t,
    {
      message: { text: "fixture-only source description" },
      suppressions: [{ kind: "inSource", justification: "fixture-only scanner reason" }],
      locations: [position({ uri: primary.file }, 2), position({ index: 0 }, 1)],
    },
    null,
  );
  assert.deepEqual(output.evidence, { status: "complete", fileCount: 2 });
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [primary, secondary]);
  assert.deepEqual(lines(output.process.reportedMarks?.[0]?.sourceEvidence), [primary]);
  assert.doesNotMatch(output.sarif, /fixture-only|suppressions/);
});

it("keeps an unverified mark on its primary file when only an extra position is valid", async (t) => {
  const output = await observe(
    t,
    {
      suppressions: [{ kind: "inSource" }],
      locations: [position({ uri: primary.file }, 3), position({ index: 0 }, 1)],
    },
    null,
  );
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [secondary]);
  assert.deepEqual(output.process.reportedMarks, [
    {
      status: "unverified",
      sourceEvidence: { status: "missing", reported: [{ file: primary.file, pattern: rule }] },
    },
  ]);
});

it("does not correlate a conflicting primary artifact reference with a native occurrence", async (t) => {
  const output = await observe(t, {
    locations: [position({ uri: primary.file, index: 0 }, 2)],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 2);
  assert.equal(output.report.blocking, true);
  assert.ok(output.report.findingSources?.every(({ evidence }) => evidence.status === "located"));
});

it("does not rewrite a POSIX backslash in a secondary URI into a verified path", async (t) => {
  if (process.platform === "win32") {
    t.skip("Backslash is a path separator on Windows");
    return;
  }
  const output = await observe(t, {
    locations: [position({ uri: primary.file }, 2), position({ uri: ".%5Csource.py" }, 1)],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [primary]);
  assert.deepEqual(output.report.findingSources?.[1], {
    severity: "high",
    evidence: { status: "invalid", reported: [{ pattern: rule }] },
  });
});

it("does not bind an unknown SARIF base to the project", async (t) => {
  const output = await observe(t, {
    locations: [
      position({ uri: primary.file, uriBaseId: "%SRCROOT%" }, 2),
      position({ uri: secondary.file, uriBaseId: "%OTHERROOT%" }, 1),
    ],
  });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [primary]);
  assert.deepEqual(output.report.findingSources?.[1], {
    severity: "high",
    evidence: { status: "invalid", reported: [{ pattern: rule }] },
  });
});

it("keeps a verified start without emitting a reversed end span", async (t) => {
  const shifted = position({ index: 0 }, 1);
  Object.assign(shifted.physicalLocation.region, { startColumn: 3, endLine: 1, endColumn: 1 });
  const output = await observe(t, { locations: [position({ uri: primary.file }, 2), shifted] });
  assert.equal(output.evidence.status, "partial");
  assert.equal(output.report.count, 1);
  assert.deepEqual(lines(imported(output.sarif).sourceEvidence), [primary, secondary]);
  assert.doesNotMatch(output.sarif, /endColumn/);
});
