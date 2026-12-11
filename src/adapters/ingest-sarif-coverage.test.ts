import assert from "node:assert/strict";
import { it } from "node:test";
import { ingestStrict, parseSarif } from "./ingest.js";

function importResults(results: unknown[]) {
  const outcome = ingestStrict(
    "sarif",
    JSON.stringify({ runs: [{ tool: { driver: { name: "fixture" } }, results }] }),
  );
  assert.ok(outcome.ok);
  return outcome;
}

it("keeps an unattributed active duplicate visible after a located copy supplies evidence", () => {
  const fingerprints = { primary: "synthetic" };
  const precise = {
    fingerprints,
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: "src/fixture.ts" },
          region: { startLine: 9 },
        },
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
      locations: [{ file: "src/fixture.ts", line: 9 }],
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
    { ...unattributed, suppressions: [{ kind: "inSource" }] },
  ]);
  assert.equal(filtered.coverage, undefined);
  assert.equal(filtered.findings.length, 1);
  assert.equal(filtered.findings[0].scanIncomplete, undefined);
  assert.equal(filtered.suppressed, 1);
  assert.equal(filtered.inSourceSuppressions, 1);
});
