import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ingestStrict } from "./ingest.js";

const result = (k: number, fingerprint?: Record<string, unknown>, level = "warning") => ({
  ruleId: `R${k % 3}`,
  level,
  message: { text: `finding ${k}` },
  locations: [
    {
      physicalLocation: {
        artifactLocation: { uri: `src/f${k}.c` },
        region: { startLine: 10 + k },
      },
    },
  ],
  ...fingerprint,
});
const report = (results: unknown[]) =>
  JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "t" } }, results }] });
const findingsOf = (json: string) => {
  const outcome = ingestStrict("sarif", json);
  assert.ok(outcome.ok);
  return outcome.findings as Array<{ fingerprint?: string; occurrences?: number }>;
};

describe("SARIF: repeated results collapse by fingerprint", () => {
  it("turns 1,000 results over 250 partial fingerprints into 250 findings of 4 occurrences", () => {
    const results = Array.from({ length: 1000 }, (_, i) =>
      result(i % 250, { partialFingerprints: { primaryLocationLineHash: `fp${i % 250}` } }),
    );
    const findings = findingsOf(report(results));
    assert.equal(findings.length, 250);
    assert.ok(findings.every((f) => f.occurrences === 4));
    assert.equal(findings[0].fingerprint, "partialFingerprints:primaryLocationLineHash=fp0");
  });

  it("prefers `fingerprints`, and keeps the highest severity of the copies", () => {
    const findings = findingsOf(
      report([
        result(1, { fingerprints: { v1: "A" }, partialFingerprints: { h: "1" } }, "note"),
        result(1, { fingerprints: { v1: "A" }, partialFingerprints: { h: "2" } }, "error"),
      ]),
    );
    assert.equal(findings.length, 1);
    assert.equal(findings[0].fingerprint, "fingerprints:v1=A");
    assert.equal((findings[0] as { severity?: string }).severity, "high");
    assert.equal(findings[0].occurrences, 2);
  });

  it("falls back to rule, location and message, so distinct results at one line stay apart", () => {
    const twice = [result(7), result(7)];
    const other = { ...result(7), message: { text: "another package" } };
    const findings = findingsOf(report([...twice, other]));
    assert.deepEqual(
      findings.map((f) => f.occurrences),
      [2, 1],
    );
  });

  it("ignores Semgrep's `requires login` placeholder, so different lines stay apart", () => {
    const placeholder = { fingerprints: { "matchBasedId/v1": "requires login" } };
    const findings = findingsOf(report([result(3, placeholder), result(6, placeholder)]));
    assert.equal(findings.length, 2);
    assert.ok(findings.every((f) => f.fingerprint?.startsWith("location:")));
  });
});

describe("SARIF: offline scanner placeholders", () => {
  it("keeps a usable full fingerprint that accompanies a placeholder", () => {
    const real = { stable: "fixture-id" };
    const first = result(1, { fingerprints: { ...real, "matchBasedId/v1": "requires login" } });
    const second = result(1, { fingerprints: real });
    const findings = findingsOf(report([first, second]));
    assert.equal(findings.length, 1);
    assert.equal(findings[0].fingerprint, "fingerprints:stable=fixture-id");
    assert.equal(findings[0].occurrences, 2);
  });

  it("accepts a usable partial fingerprint when the full map has only a placeholder", () => {
    const partialFingerprints = { stable: "fixture-id" };
    const full = { "matchBasedId/v1": "requires login" };
    const first = result(1, { fingerprints: full, partialFingerprints });
    const second = result(1, { partialFingerprints });
    const findings = findingsOf(report([first, second]));
    assert.equal(findings.length, 1);
    assert.equal(findings[0].fingerprint, "partialFingerprints:stable=fixture-id");
    assert.equal(findings[0].occurrences, 2);
  });
});
