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

it("keeps explicit, indexed and position source rules without inventing a line", () => {
  const outcome = importResults([
    { ruleId: "explicit/rule", message: { text: "Explicit source" } },
    { ruleIndex: 0, locations: [], message: { text: "Indexed source" } },
    {
      ruleIndex: 0,
      locations: [{ properties: { "sandstreamKit/sourcePattern": "position/rule" } }],
      message: { text: "Position source" },
    },
    { message: { text: "Unattributed synthetic finding" } },
  ]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "partial");
  assert.deepEqual(
    outcome.findings.map(({ scanIncomplete }) => scanIncomplete),
    [undefined, undefined, undefined, true],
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

it("keeps safe rule labels when a reported index or position is malformed", () => {
  const indexed = importResults([{ ruleIndex: 12 }, { ruleIndex: 12, ruleId: "explicit/rule" }]);
  assert.equal(indexed.coverage, "partial");
  assert.equal(indexed.reportGap, "malformed");
  assert.deepEqual(
    indexed.findings.map(({ sourceEvidence }) => sourceEvidence),
    [{ status: "invalid" }, { status: "missing", reported: [{ pattern: "explicit/rule" }] }],
  );

  const positioned = importResults([
    { ruleId: "explicit/rule", locations: [location({ uri: "src/fixture.ts" }, 0)] },
  ]);
  assert.equal(positioned.coverage, "partial");
  assert.equal(positioned.reportGap, "malformed");
  assert.equal(positioned.findings[0].status, "fail");
  assert.deepEqual(positioned.findings[0].sourceEvidence, {
    status: "invalid",
    reported: [{ file: "src/fixture.ts", pattern: "explicit/rule" }],
  });
  assert.doesNotMatch(JSON.stringify(toSarif(positioned.findings)), /"physicalLocation"/);
});

it("keeps a generated export rule ID separate from missing source evidence", () => {
  const native = importResults([{ message: { text: "Unattributed synthetic finding" } }]);
  assert.deepEqual(native.findings[0].sourceEvidence, { status: "missing" });
  const exported = JSON.stringify(toSarif(native.findings, false));
  assert.match(exported, /"ruleId":"fixture: \(rule\)"/);
  assert.match(exported, /"sandstreamKit\/reportedSources":\[\]/);
  const replay = ingestStrict("sarif", exported);
  assert.ok(replay.ok);
  assert.equal(replay.coverage, "partial");
  assert.deepEqual(replay.findings[0].sourceEvidence, { status: "missing" });
});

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
    reported: [{ pattern: "js/rule" }],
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
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "invalid",
    reported: [{ file: "src/indexed.ts", pattern: "js/rule" }],
  });
});

it("reports incomplete coverage for an out-of-range artifact index on a finding", () => {
  const outcome = importResults([{ ruleId: "js/rule", locations: [location({ index: 2 }, 7)] }]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.findings[0]?.status, "fail");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "invalid",
    reported: [{ pattern: "js/rule" }],
  });
});

it("retains a valid indexed position when another index cannot be resolved", () => {
  const good = location({ index: 0 }, 3);
  const bad = location({ index: 2 }, 7);
  for (const locations of [
    [good, bad],
    [bad, good],
  ]) {
    const outcome = importResults([{ ruleId: "js/rule", locations }]);
    assert.equal(outcome.coverage, "partial");
    assert.equal(outcome.reportGap, "malformed");
    assert.equal(outcome.findings[0]?.status, "fail");
    assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
      status: "located",
      reported: [{ pattern: "js/rule" }],
      locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
    });
  }
});

it("retains an explicit URI when its artifact index is out of range", () => {
  const artifact = { uri: "src/direct.ts", index: 2 };
  const outcome = importResults([{ ruleId: "js/rule", locations: [location(artifact, 5)] }]);
  assert.equal(outcome.coverage, "partial");
  assert.equal(outcome.reportGap, "malformed");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [{ file: "src/direct.ts", line: 5, pattern: "js/rule" }],
  });
});

it("keeps an incomplete report incomplete when repeated findings collapse", () => {
  const common = { ruleId: "js/rule", fingerprints: { primary: "repeat" } };
  const outcome = importResults([
    { ...common, locations: [location({ index: 2 }, 7)] },
    { ...common, locations: [location({ index: 0 }, 3)] },
  ]);
  assert.equal(outcome.reportGap, "malformed");
  assert.equal(outcome.findings.length, 1);
  const [finding] = outcome.findings;
  assert.ok("occurrences" in finding);
  assert.equal(finding.occurrences, 2);
  assert.deepEqual(finding.sourceEvidence, {
    status: "located",
    reported: [{ pattern: "js/rule" }],
    locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
  });
});

it("rejects an invalid explicit pattern while retaining a safe sibling", () => {
  for (const raw of [null, "bad\u0000pattern"]) {
    const bad = {
      ...location({ uri: "src/direct.ts" }, 5),
      properties: { "sandstreamKit/sourcePattern": raw },
    };
    const outcome = importResults([
      { ruleId: "js/rule", locations: [bad, location({ index: 0 }, 3)] },
    ]);
    assert.equal(outcome.reportGap, "malformed");
    assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
      status: "located",
      reported: [{ file: "src/direct.ts" }],
      locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
    });
  }
});

it("accepts a direct URI with either an omitted index or the unset index sentinel", () => {
  const first = { uri: "src/first.ts" };
  const second = { uri: "src/second.ts", index: -1 };
  const outcome = importResults([
    { ruleId: "js/rule", locations: [location(first, 2), location(second, 7)] },
  ]);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [
      { file: "src/first.ts", line: 2, pattern: "js/rule" },
      { file: "src/second.ts", line: 7, pattern: "js/rule" },
    ],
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
  const properties = { "sandstreamKit/sourcePattern": "js/rule" };
  assert.deepEqual(exported.runs[0].results[0].locations, [
    { ...location({ uri: "src/indexed.ts" }, 2), properties },
    { ...location({ uri: "src/direct.ts" }, 5), properties },
  ]);
});

it("keeps a valid location when the result names no rule", () => {
  assert.deepEqual(
    sarifSourceEvidence([location({ uri: "src/a.ts" }, 12)], [], undefined).evidence,
    {
      status: "located",
      locations: [{ file: "src/a.ts", line: 12 }],
    },
  );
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
    {
      ...location({ uri: "package-lock.json" }, 7),
      properties: { "sandstreamKit/sourcePattern": "CVE-2024-0001" },
    },
  ]);
});

it("round-trips the pattern for each position without changing the exported result rule", () => {
  const finding: SecurityCheckResult = {
    category: "exposure",
    name: "fixture-rule",
    status: "fail",
    detail: "Synthetic finding",
    sourceEvidence: {
      status: "located",
      locations: [
        { file: "src/synthetic.ts", line: 5, pattern: "fixture/first" },
        { file: "src/synthetic.ts", line: 8, pattern: "fixture/second" },
      ],
    },
  };
  const outcome = ingestStrict("sarif", JSON.stringify(toSarif([finding])));
  assert.ok(outcome.ok);
  assert.equal(outcome.coverage, undefined);
  assert.equal(outcome.findings[0]?.name, "kit: fixture-rule");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, finding.sourceEvidence);
});

it("keeps distinct indexed files without lines even when they share a supplementary label", () => {
  const properties = { "sandstreamKit/reportedSources": [{ file: "summary.txt" }] };
  const outcome = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, undefined)], properties },
    { ruleIndex: 0, locations: [location({ index: 1 }, undefined)], properties },
  ]);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(
    outcome.findings.map(({ sourceEvidence }) => sourceEvidence),
    [
      {
        status: "missing",
        reported: [{ file: "src/indexed.ts", pattern: "js/rule" }, { file: "summary.txt" }],
      },
      {
        status: "missing",
        reported: [{ file: "yarn.lock", pattern: "js/rule" }, { file: "summary.txt" }],
      },
    ],
  );
  assert.match(outcome.findings[0]?.detail ?? "", /src\/indexed\.ts/);
});

it("merges direct and indexed reports of the same file without a line", () => {
  const { findings } = importResults([
    { ruleIndex: 0, locations: [location({ index: 0 }, undefined)] },
    { ruleId: "js/rule", locations: [location({ uri: "src/indexed.ts" }, undefined)] },
  ]);
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.ok("occurrences" in finding);
  assert.equal(finding.occurrences, 2);
  assert.deepEqual(finding.sourceEvidence, {
    status: "missing",
    reported: [{ file: "src/indexed.ts", pattern: "js/rule" }],
  });
});

it("keeps both reported files when a scanner fingerprint identifies one finding", () => {
  const fingerprints = { primary: "known-id" };
  const { findings } = importResults([
    { ruleIndex: 0, fingerprints, locations: [location({ index: 0 }, undefined)] },
    { ruleIndex: 0, fingerprints, locations: [location({ index: 1 }, undefined)] },
  ]);
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.ok("fingerprint" in finding && "occurrences" in finding);
  assert.equal(finding.fingerprint, "fingerprints:primary=known-id");
  assert.equal(finding.occurrences, 2);
  assert.deepEqual(finding.sourceEvidence, {
    status: "missing",
    reported: [
      { file: "src/indexed.ts", pattern: "js/rule" },
      { file: "yarn.lock", pattern: "js/rule" },
    ],
  });
});

it("round-trips reported labels without adding a physical location or a missing rule", () => {
  const { findings } = importResults([
    {
      locations: [location({ uri: "src/summary.txt" }, undefined)],
      properties: { "sandstreamKit/reportedSources": [{ pattern: "scanner/advisory" }] },
    },
  ]);
  const exported = toSarif(findings) as {
    runs: { results: { locations?: unknown[]; properties?: unknown }[] }[];
  };
  const result = exported.runs[0].results[0];
  assert.equal(result.locations, undefined);
  const reported = [{ file: "src/summary.txt" }, { pattern: "scanner/advisory" }];
  assert.deepEqual(result.properties, { "sandstreamKit/reportedSources": reported });

  const outcome = ingestStrict("sarif", JSON.stringify(exported));
  assert.ok(outcome.ok);
  assert.equal(outcome.coverage, undefined);
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, { status: "missing", reported });
});

it("retains valid positions and reported labels when a reported label is malformed", () => {
  const outcome = importResults([
    {
      ruleIndex: 0,
      locations: [location({ index: 0 }, 3)],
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
  assert.equal(outcome.findings[0]?.status, "fail");
  assert.deepEqual(outcome.findings[0]?.sourceEvidence, {
    status: "located",
    locations: [{ file: "src/indexed.ts", line: 3, pattern: "js/rule" }],
    reported: [{ file: "src/good.ts", pattern: "good/rule" }, { pattern: "other/rule" }],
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
  assert.deepEqual(result.findings[0].sourceEvidence, { status: "missing" });
  assert.deepEqual(result.findings[0].findingSources, sources);
});

it("keeps valid nested source evidence if the associated archive offset is malformed", () => {
  const evidence = {
    status: "located",
    locations: [{ file: "dist/candidate.js", line: 12 }],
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
