import assert from "node:assert/strict";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import type { SecurityCheckResult } from "./check-security.js";
import { toSarif } from "./sbom.js";
import { mergeFindings } from "./scanners.js";
import { sarifSourceEvidence } from "./sarif-source-evidence.js";

function location(uriOrIndex: { uri?: string; index?: number }, startLine: unknown) {
  return { physicalLocation: { artifactLocation: uriOrIndex, region: { startLine } } };
}

it("validates direct and indexed artifact locations in the order reported", () => {
  const artifacts = [{ location: { uri: "src/indexed.ts" } }];
  assert.deepEqual(
    sarifSourceEvidence(
      [location({ uri: "src/a.ts" }, 4), location({ index: 0 }, 7)],
      artifacts,
      "js/unsafe-call",
    ).evidence,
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
  assert.deepEqual(sarifSourceEvidence([location(artifact, undefined)], [], "rule").evidence, {
    status: "missing",
  });
  assert.deepEqual(sarifSourceEvidence([location(artifact, 0)], [], "rule").evidence, {
    status: "invalid",
  });
  assert.deepEqual(sarifSourceEvidence([location({ index: 2 }, 3)], [], "rule").evidence, {
    status: "invalid",
  });
  assert.deepEqual(sarifSourceEvidence([location({ index: -1 }, 3)], [], "rule").evidence, {
    status: "missing",
  });
  assert.deepEqual(
    sarifSourceEvidence(
      [{ physicalLocation: { artifactLocation: artifact, region: 3 } }],
      [],
      "rule",
    ).evidence,
    { status: "invalid" },
  );
  assert.deepEqual(
    sarifSourceEvidence([location({ uri: "src/a\u001b[31m.ts" }, 3)], [], "rule").evidence,
    {
      status: "invalid",
    },
  );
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
  assert.equal(findings[0].status, "fail");
  assert.deepEqual(findings[0].sourceEvidence, {
    status: "located",
    locations: [
      { file: "src/indexed.ts", line: 3, pattern: "js/rule" },
      { file: "src/indexed.ts", line: 9, pattern: "js/rule" },
    ],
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
    {
      ...location({ uri: "src/indexed.ts" }, 2),
      properties: { "sandstreamKit/sourcePattern": "js/rule" },
    },
    {
      ...location({ uri: "src/direct.ts" }, 5),
      properties: { "sandstreamKit/sourcePattern": "js/rule" },
    },
  ]);
});

it("deduplicates indexed and inline copies of the same rule at the same location", () => {
  const findings = importResults([
    {
      ruleIndex: 0,
      locations: [location({ index: 0 }, 3)],
      message: { text: "Synthetic finding" },
    },
    {
      ruleId: "js/rule",
      locations: [location({ uri: "src/indexed.ts" }, 3)],
      message: { text: "Synthetic finding" },
    },
  ]).findings;
  assert.equal(findings.length, 1);
  assert.equal((findings[0] as { occurrences?: number }).occurrences, 2);
});

it("keeps a finding and marks the report incomplete when its artifact index is out of range", () => {
  const outcome = importResults([{ ruleId: "js/rule", locations: [location({ index: 2 }, 3)] }]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.findings[0]?.status, "fail");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, { status: "invalid" });
});

it("keeps valid positions when another position refers to a missing artifact", () => {
  const good = location({ index: 0 }, 3);
  const bad = location({ index: 2 }, 7);
  for (const locations of [
    [good, bad],
    [bad, good],
  ]) {
    const outcome = importResults([{ ruleId: "js/rule", locations }]);
    assert.equal(outcome.coverage, "partial");
    assert.equal(outcome.reportGap, "malformed");
    assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
      status: "located",
      locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
    });
  }

  const direct = importResults([
    { ruleId: "js/rule", locations: [location({ uri: "src/direct.ts", index: 2 }, 5)] },
  ]);
  assert.equal(direct.reportGap, "malformed");
  assert.deepEqual(direct.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [{ file: "src/direct.ts", line: 5, pattern: "js/rule" }],
  });
});

it("keeps the location gap when an invalid duplicate collapses into a located finding", () => {
  const fingerprints = { primary: "repeat" };
  const outcome = importResults([
    { ruleId: "js/rule", fingerprints, locations: [location({ index: 2 }, 9)] },
    { ruleId: "js/rule", fingerprints, locations: [location({ index: 0 }, 3)] },
  ]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.findings.length, 1);
  assert.equal((outcome.findings[0] as { occurrences?: number }).occurrences, 2);
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
  });
});

it("uses the legacy rule ID for direct locations with an unset artifact index", () => {
  const outcome = importResults([
    { ruleId: "js/rule", locations: [location({ uri: "src/first.ts" }, 2)] },
    { ruleId: "js/rule", locations: [location({ uri: "src/second.ts", index: -1 }, 7)] },
  ]);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(
    outcome.findings.map(({ sourceEvidence }) => sourceEvidence),
    [
      { status: "located", locations: [{ file: "src/first.ts", line: 2, pattern: "js/rule" }] },
      { status: "located", locations: [{ file: "src/second.ts", line: 7, pattern: "js/rule" }] },
    ],
  );
});

it("round-trips different source patterns at the same place without changing the SARIF rule ID", () => {
  const finding: SecurityCheckResult = {
    category: "exposure",
    name: "local scanner: fixture",
    status: "fail",
    detail: "Synthetic finding",
    sourceEvidence: {
      status: "located",
      locations: [
        { file: "src/synthetic.ts", line: 5, pattern: "fixture/first" },
        { file: "src/synthetic.ts", line: 5, pattern: "fixture/second" },
      ],
    },
  };
  const exported = toSarif([finding]) as {
    runs: { tool: { driver: { rules: { id: string }[] } }; results: { ruleId: string }[] }[];
  };
  assert.equal(exported.runs[0].results[0].ruleId, finding.name);
  assert.equal(exported.runs[0].tool.driver.rules[0].id, finding.name);
  const reimport = ingestStrict("sarif", JSON.stringify(exported));
  assert.ok(reimport.ok);
  assert.equal(reimport.coverage, undefined);
  assert.deepEqual(reimport.findings[0].sourceEvidence, finding.sourceEvidence);
});

it("keeps a valid position and rejects the explicitly malformed source pattern of its peer", () => {
  const outcome = importResults([
    {
      ruleId: "js/rule",
      locations: [
        {
          ...location({ uri: "src/bad.ts" }, 2),
          properties: { "sandstreamKit/sourcePattern": null },
        },
        {
          ...location({ uri: "src/good.ts" }, 3),
          properties: { "sandstreamKit/sourcePattern": "original/pattern" },
        },
      ],
    },
  ]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [{ file: "src/good.ts", line: 3, pattern: "original/pattern" }],
  });
});
