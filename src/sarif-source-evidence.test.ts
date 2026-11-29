import assert from "node:assert/strict";
import { it } from "node:test";
import { parseSarif } from "./adapters/ingest-sarif.js";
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
    reported: [{ file: "src/a.ts", pattern: "rule" }],
  });
  assert.deepEqual(sarifSourceEvidence([location(artifact, 0)], [], "rule").evidence, {
    status: "invalid",
    reported: [{ file: "src/a.ts", pattern: "rule" }],
  });
  assert.deepEqual(sarifSourceEvidence([location({ index: 2 }, 3)], [], "rule").evidence, {
    status: "invalid",
    reported: [{ pattern: "rule" }],
  });
  assert.deepEqual(sarifSourceEvidence([location({ index: -1 }, 3)], [], "rule").evidence, {
    status: "missing",
    reported: [{ pattern: "rule" }],
  });
  assert.deepEqual(
    sarifSourceEvidence(
      [{ physicalLocation: { artifactLocation: artifact, region: 3 } }],
      [],
      "rule",
    ).evidence,
    { status: "invalid", reported: [{ file: "src/a.ts", pattern: "rule" }] },
  );
  assert.deepEqual(
    sarifSourceEvidence([location({ uri: "src/a\u001b[31m.ts" }, 3)], [], "rule").evidence,
    {
      status: "invalid",
      reported: [{ pattern: "rule" }],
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
          artifacts: [{ location: { uri: "src/indexed.ts" } }, { location: { uri: "yarn.lock" } }],
          results,
        },
      ],
    }),
  );
  assert.ok(r.ok);
  return r;
}

it("retains explicit and indexed rules when there is no physical location", () => {
  const outcome = importResults([
    { ruleId: "explicit/rule", message: { text: "Explicit source" } },
    { ruleIndex: 0, locations: [], message: { text: "Indexed source" } },
    {
      ruleIndex: 0,
      locations: [{ properties: { "sandstreamKit/sourcePattern": "position/rule" } }],
      message: { text: "Position source metadata" },
    },
    {
      message: { text: "A message is not a source ID" },
      fingerprints: { primary: "unidentified" },
    },
  ]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "partial");
  assert.equal(outcome.findings.length, 4);
  assert.equal(outcome.findings[3].scanIncomplete, true);
  assert.ok(
    outcome.findings.slice(0, 3).every(({ scanIncomplete }) => scanIncomplete === undefined),
  );
  assert.deepEqual(
    outcome.findings.map(({ sourceEvidence }) => sourceEvidence),
    [
      { status: "missing", reported: [{ pattern: "explicit/rule" }] },
      { status: "missing", reported: [{ pattern: "js/rule" }] },
      { status: "missing", reported: [{ pattern: "position/rule" }] },
      { status: "missing" },
    ],
  );
});

it("keeps an unattributed active duplicate visible after a located copy supplies evidence", () => {
  const fingerprints = { primary: "synthetic" };
  const precise = {
    fingerprints,
    locations: [
      {
        ...location({ uri: "src/fixture.ts" }, 9),
        properties: { "sandstreamKit/sourcePattern": "observed/rule" },
      },
    ],
  };
  const unattributed = { fingerprints, message: { text: "Unattributed synthetic occurrence" } };
  for (const results of [
    [precise, unattributed],
    [unattributed, precise],
  ]) {
    const outcome = importResults(results);
    assert.equal(outcome.coverage, "partial");
    assert.equal(outcome.reportGap, "partial");
    assert.equal(outcome.findings.length, 1);
    const [row] = outcome.findings;
    assert.equal(row.status, "fail");
    assert.equal(row.hasFindings, true);
    assert.equal(row.didNotRun, true);
    assert.equal(row.scanIncomplete, true);
    assert.equal((row as { occurrences?: number }).occurrences, 2);
    assert.deepEqual(row.sourceEvidence, {
      status: "located",
      locations: [{ file: "src/fixture.ts", line: 9, pattern: "observed/rule" }],
    });
  }

  const raw = parseSarif(
    JSON.stringify({
      runs: [{ tool: { driver: { name: "fixture" } }, results: [precise, unattributed] }],
    }),
  );
  assert.equal(raw.length, 1);
  assert.equal(raw[0].scanIncomplete, undefined);
  assert.equal(raw[0].hasFindings, undefined);

  const filtered = importResults([
    precise,
    { ...unattributed, kind: "informational" },
    { ...unattributed, suppressions: [{ justification: "Synthetic suppression reason" }] },
  ]);
  assert.equal(filtered.coverage, undefined);
  assert.equal(filtered.findings.length, 1);
  assert.equal(filtered.findings[0].scanIncomplete, undefined);
  assert.equal(filtered.suppressed, 1);
});

it("keeps separate labels for an invalid line and does not export a physical location", () => {
  const outcome = importResults([
    { ruleId: "explicit/rule", locations: [location({ uri: "src/fixture.ts" }, 0)] },
  ]);
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.findings[0].status, "fail");
  assert.deepEqual(outcome.findings[0].sourceEvidence, {
    status: "invalid",
    reported: [{ file: "src/fixture.ts", pattern: "explicit/rule" }],
  });
  assert.doesNotMatch(JSON.stringify(toSarif(outcome.findings)), /"physicalLocation"/);
});

it("rejects an unresolved rule index without losing an explicit safe rule", () => {
  const outcome = importResults([{ ruleIndex: 12 }, { ruleIndex: 12, ruleId: "explicit/rule" }]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.deepEqual(
    outcome.findings.map(({ sourceEvidence }) => sourceEvidence),
    [{ status: "invalid" }, { status: "missing", reported: [{ pattern: "explicit/rule" }] }],
  );
});

it("preserves a nested source when the outer result identifies only a rule", () => {
  const source = {
    severity: "high",
    evidence: {
      status: "located",
      locations: [{ file: "src/nested.ts", line: 8, pattern: "nested/rule" }],
    },
  };
  const outcome = importResults([
    { ruleIndex: 0, properties: { "sandstreamKit/findingSources": [source] } },
  ]);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(outcome.findings[0].findingSources, [source]);
  assert.deepEqual(outcome.findings[0].sourceEvidence, {
    status: "missing",
    reported: [{ pattern: "js/rule" }],
  });
});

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
    reported: [{ pattern: "js/rule" }],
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
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "invalid",
    reported: [{ file: "src/indexed.ts", pattern: "js/rule" }],
  });
});

it("carries distinct locations of the same fingerprint through scanner merging and SARIF export", () => {
  const fingerprints = { primary: "same-finding" };
  const first = importResults([{ ruleId: "js/rule", fingerprints }]).findings;
  const indexed = importResults([
    { ruleIndex: 0, fingerprints, locations: [location({ index: 0 }, 2)] },
  ]).findings;
  const direct = importResults([
    { ruleId: "js/rule", fingerprints, locations: [location({ uri: "src/direct.ts" }, 5)] },
  ]).findings;
  const merged = mergeFindings([
    { id: "first", findings: first },
    { id: "indexed", findings: indexed },
    { id: "direct", findings: direct },
  ]);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].sourceEvidence, {
    status: "located",
    reported: [{ pattern: "js/rule" }],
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
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "invalid",
    reported: [{ pattern: "js/rule" }],
  });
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
      reported: [{ pattern: "js/rule" }],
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
    reported: [{ pattern: "js/rule" }],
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
    reported: [{ file: "src/bad.ts" }],
    locations: [{ file: "src/good.ts", line: 3, pattern: "original/pattern" }],
  });
});

it("keeps different indexed artifacts as separate findings even without line numbers", () => {
  const outcome = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, undefined)] },
    { ruleIndex: 0, locations: [location({ index: 1 }, undefined)] },
  ]);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(
    outcome.findings.map(({ sourceEvidence }) => sourceEvidence),
    [
      { status: "missing", reported: [{ file: "src/indexed.ts", pattern: "js/rule" }] },
      { status: "missing", reported: [{ file: "yarn.lock", pattern: "js/rule" }] },
    ],
  );
  assert.match(outcome.findings[0].detail, /src\/indexed\.ts/);
});

it("deduplicates direct and indexed labels for the same file without a line", () => {
  const { findings } = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, undefined)] },
    { ruleId: "js/rule", locations: [location({ uri: "src/indexed.ts" }, undefined)] },
  ]);
  assert.equal(findings.length, 1);
  assert.equal((findings[0] as { occurrences?: number }).occurrences, 2);
  assert.deepEqual(findings[0].sourceEvidence, {
    status: "missing",
    reported: [{ file: "src/indexed.ts", pattern: "js/rule" }],
  });
});

it("preserves the scanner fingerprint and the file labels of repeated results", () => {
  const fingerprints = { primary: "known-id" };
  const { findings } = importResults([
    { ruleIndex: 0, fingerprints, locations: [location({ index: 0 }, undefined)] },
    { ruleIndex: 0, fingerprints, locations: [location({ index: 1 }, undefined)] },
  ]);
  assert.equal(findings.length, 1);
  const finding = findings[0] as { fingerprint?: string; occurrences?: number };
  assert.equal(finding.fingerprint, "fingerprints:primary=known-id");
  assert.equal(finding.occurrences, 2);
  assert.deepEqual(findings[0].sourceEvidence, {
    status: "missing",
    reported: [
      { file: "src/indexed.ts", pattern: "js/rule" },
      { file: "yarn.lock", pattern: "js/rule" },
    ],
  });
});

it("exports and imports reported-only labels without inventing a physical location", () => {
  const { findings } = importResults([
    {
      ruleId: "js/rule",
      locations: [
        {
          ...location({ index: 0 }, undefined),
          properties: { "sandstreamKit/sourcePattern": "scanner/id" },
        },
      ],
    },
  ]);
  const exported = toSarif(findings) as {
    runs: { results: { ruleId: string; locations?: unknown[]; properties?: unknown }[] }[];
  };
  const result = exported.runs[0].results[0];
  assert.equal(result.ruleId, findings[0].name);
  assert.equal(result.locations, undefined);
  assert.deepEqual(result.properties, {
    "sandstreamKit/reportedSources": [{ file: "src/indexed.ts", pattern: "scanner/id" }],
  });
  const reimport = ingestStrict("sarif", JSON.stringify(exported));
  assert.ok(reimport.ok);
  assert.equal(reimport.coverage, undefined);
  assert.deepEqual(reimport.findings[0].sourceEvidence, {
    status: "missing",
    reported: [{ file: "src/indexed.ts", pattern: "scanner/id" }],
  });
});

it("keeps a valid reported label when its peer contains an invalid label", () => {
  const outcome = importResults([
    {
      ruleId: "js/rule",
      properties: {
        "sandstreamKit/reportedSources": [
          { file: "src/good.ts", pattern: "good/rule" },
          { file: "src/bad\u001b[31m.ts", pattern: "other/rule" },
          null,
        ],
      },
    },
  ]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.deepEqual(outcome.findings[0].sourceEvidence, {
    status: "invalid",
    reported: [{ file: "src/good.ts", pattern: "good/rule" }, { pattern: "other/rule" }],
  });
});

it("keeps indexed artifacts distinct when they share supplementary labels", () => {
  const properties = { "sandstreamKit/reportedSources": [{ file: "summary.txt" }] };
  const { findings } = importResults(
    [0, 1].map((index) => ({
      ruleIndex: 0,
      locations: [location({ index }, undefined)],
      properties,
    })),
  );
  assert.equal(findings.length, 2);
  assert.deepEqual(findings[0].sourceEvidence, {
    status: "missing",
    reported: [{ file: "src/indexed.ts", pattern: "js/rule" }, { file: "summary.txt" }],
  });
});

it("round-trips archive bytes as nested evidence without a SARIF physical line", () => {
  const file = "dist/app  archive.asar";
  const sources = [
    {
      evidence: { status: "missing" as const, reported: [{ file, pattern: "stripe-key" }] },
      archiveEvidence: { file, byteOffset: 55, pattern: "stripe-key" },
    },
  ];
  const exported = toSarif([
    {
      category: "exposure",
      name: "client built bundle",
      status: "fail",
      detail: "A bundled credential shape",
      findingSources: sources,
    },
  ]) as { runs: { results: { locations?: unknown[] }[] }[] };
  assert.equal(exported.runs[0].results[0].locations, undefined);
  const result = ingestStrict("sarif", JSON.stringify(exported));
  assert.ok(result.ok);
  assert.equal(result.coverage, undefined);
  assert.deepEqual(result.findings[0].findingSources, sources);
});

it("keeps valid nested source evidence if the associated archive offset is malformed", () => {
  const evidence = {
    status: "missing",
    reported: [{ file: "dist/app.asar", pattern: "stripe-key" }],
  };
  const result = importResults([
    {
      ruleId: "stripe-key",
      properties: {
        "sandstreamKit/findingSources": [
          {
            evidence,
            archiveEvidence: { file: "dist/app.asar", byteOffset: -1, pattern: "stripe-key" },
          },
        ],
      },
    },
  ]);
  assert.equal(result.coverage, "partial");
  assert.equal(result.reportGap, "malformed");
  assert.deepEqual(result.findings[0].findingSources, [{ evidence }]);
});

it("keeps verified archive bytes when the line-evidence envelope is missing", () => {
  const archiveEvidence = { file: "dist/app.asar", byteOffset: 0, pattern: "stripe-key" };
  const result = importResults([
    {
      ruleId: "stripe-key",
      properties: { "sandstreamKit/findingSources": [{ archiveEvidence }] },
    },
  ]);
  assert.equal(result.coverage, "partial");
  assert.deepEqual(result.findings[0].findingSources, [
    {
      archiveEvidence,
      evidence: {
        status: "invalid",
        reported: [{ file: archiveEvidence.file, pattern: archiveEvidence.pattern }],
      },
    },
  ]);
});
