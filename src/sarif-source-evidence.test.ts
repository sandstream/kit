import assert from "node:assert/strict";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import type { SecurityCheckResult } from "./security-types.js";
import { toSarif } from "./sbom.js";
import { mergeFindings } from "./scanners.js";
import { sarifSourceEvidence } from "./sarif-source-evidence.js";

function location(uriOrIndex: { uri: string } | { index: number }, startLine: unknown) {
  return { physicalLocation: { artifactLocation: uriOrIndex, region: { startLine } } };
}

it("validates direct and indexed artifact locations in the order reported", () => {
  const artifacts = [{ location: { uri: "src/indexed.ts" } }];
  assert.deepEqual(
    sarifSourceEvidence(
      [location({ uri: "src/a.ts" }, 4), location({ index: 0 }, 7)],
      artifacts,
      "js/unsafe-call",
    ),
    {
      status: "located",
      locations: [
        { file: "src/a.ts", line: 4, pattern: "js/unsafe-call" },
        { file: "src/indexed.ts", line: 7, pattern: "js/unsafe-call" },
      ],
    },
  );
});

it("distinguishes missing, malformed and unsafe source positions", () => {
  const artifact = { uri: "src/a.ts" };
  assert.deepEqual(sarifSourceEvidence([location(artifact, undefined)], [], "rule"), {
    status: "missing",
  });
  assert.deepEqual(sarifSourceEvidence([location(artifact, 0)], [], "rule"), { status: "invalid" });
  assert.deepEqual(sarifSourceEvidence([location({ index: 2 }, 3)], [], "rule"), {
    status: "invalid",
  });
  assert.deepEqual(sarifSourceEvidence([location({ index: -1 }, 3)], [], "rule"), {
    status: "missing",
  });
  assert.deepEqual(
    sarifSourceEvidence(
      [{ physicalLocation: { artifactLocation: artifact, region: 3 } }],
      [],
      "rule",
    ),
    { status: "invalid" },
  );
  assert.deepEqual(sarifSourceEvidence([location({ uri: "src/a\u001b[31m.ts" }, 3)], [], "rule"), {
    status: "invalid",
  });
});

function importResults(results: unknown[]) {
  const r = ingestStrict(
    "sarif",
    JSON.stringify({
      runs: [
        {
          tool: { driver: { name: "fixture", rules: [{ id: "js/rule" }] } },
          artifacts: [{ location: { uri: "src/indexed.ts" } }],
          results,
        },
      ],
    }),
  );
  assert.ok(r.ok);
  return r;
}

it("keeps all known positions and the failing status when SARIF duplicates collapse", () => {
  const fingerprint = { primary: "repeat" };
  const findings = importResults([
    { ruleId: "js/rule", kind: "review", fingerprints: fingerprint },
    { ruleIndex: 0, fingerprints: fingerprint, locations: [location({ index: 0 }, 3)] },
    { ruleId: "js/rule", fingerprints: fingerprint, locations: [location({ index: 0 }, 9)] },
  ]).findings;
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.status, "fail");
  assert.ok("occurrences" in finding);
  assert.equal(finding.occurrences, 3);
  assert.deepEqual(finding.sourceEvidence, {
    status: "located",
    locations: [
      { file: "src/indexed.ts", line: 3, pattern: "js/rule" },
      { file: "src/indexed.ts", line: 9, pattern: "js/rule" },
    ],
  });
});

it("deduplicates indexed and inline copies of the same rule at the same location", () => {
  const direct = { ruleId: "js/rule", locations: [location({ uri: "src/indexed.ts" }, 3)] };
  const message = { text: "Synthetic finding" };
  const { findings } = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, 3)], message },
    { ...direct, message },
    { ...direct, message: { text: "Distinct synthetic finding" } },
  ]);
  assert.deepEqual(
    findings.map((finding) => [
      finding.name,
      "occurrences" in finding ? finding.occurrences : undefined,
    ]),
    [
      ["fixture: js/rule", 2],
      ["fixture: js/rule", 1],
    ],
  );
  assert.deepEqual(findings[0].sourceEvidence, {
    status: "located",
    locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
  });
});

it("keeps a known finding with badly formed location data and reports incomplete coverage", () => {
  const outcome = importResults([{ ruleId: "js/rule", locations: [location({ index: 0 }, -1)] }]);
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.findings[0]?.status, "fail");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, { status: "invalid" });
});

it("carries distinct locations through scanner merging and SARIF export", () => {
  const first = importResults([{ ruleId: "js/rule" }]).findings;
  const indexed = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, 2)] },
  ]).findings;
  const direct = importResults([
    { ruleId: "js/rule", locations: [location({ uri: "src/direct.ts" }, 5)] },
  ]).findings;
  const merged = mergeFindings([
    { id: "first", findings: first },
    { id: "indexed", findings: indexed },
    { id: "direct", findings: direct },
  ]);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].sourceEvidence, {
    status: "located",
    locations: [
      { file: "src/indexed.ts", line: 2, pattern: "js/rule" },
      { file: "src/direct.ts", line: 5, pattern: "js/rule" },
    ],
  });
  const exported = toSarif(merged) as { runs: { results: { locations: unknown[] }[] }[] };
  assert.deepEqual(exported.runs[0].results[0].locations, [
    location({ uri: "src/indexed.ts" }, 2),
    location({ uri: "src/direct.ts" }, 5),
  ]);
});

it("keeps a valid location when the result names no rule", () => {
  assert.deepEqual(sarifSourceEvidence([location({ uri: "src/a.ts" }, 12)], [], undefined), {
    status: "located",
    locations: [{ file: "src/a.ts", line: 12 }],
  });
  const message = { text: "Synthetic finding" };
  const { findings } = importResults([{ locations: [location({ uri: "src/a.ts" }, 12)], message }]);
  assert.equal(findings[0]?.detail, "Synthetic finding (src/a.ts:12)");
  const exported = toSarif(mergeFindings([{ id: "fixture", findings }])) as {
    runs: { results: { locations: unknown[] }[] }[];
  };
  assert.deepEqual(exported.runs[0].results[0].locations, [location({ uri: "src/a.ts" }, 12)]);
});

it("exports one physical location when two scanners report the same line", () => {
  const finding = (pattern: string): SecurityCheckResult => ({
    category: "exposure",
    name: "CVE-2024-0001",
    status: "fail",
    detail: "Synthetic advisory",
    sourceEvidence: {
      status: "located",
      locations: [{ file: "package-lock.json", line: 7, pattern }],
    },
  });
  const merged = mergeFindings([
    { id: "first", findings: [finding("CVE-2024-0001")] },
    { id: "second", findings: [finding("GHSA-aaaa-bbbb-cccc")] },
  ]);
  const exported = toSarif(merged) as { runs: { results: { locations: unknown[] }[] }[] };
  assert.deepEqual(exported.runs[0].results[0].locations, [
    location({ uri: "package-lock.json" }, 7),
  ]);
});
