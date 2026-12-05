import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { findSecrets, redactSecrets, SECRET_PATTERNS } from "./redactSecrets.js";
import { SECRET_PATTERN_CORPUS, type PatternCorpus } from "./redactSecrets-corpus.test-support.js";

const labels = [...new Set(SECRET_PATTERNS.map((p) => p.label))];
const corpusFor = (label: string): PatternCorpus | undefined =>
  SECRET_PATTERN_CORPUS.find((c) => c.label === label);
const reports = (text: string, label: string): boolean =>
  findSecrets(text).some((f) => f.label === label);

describe("secret pattern corpus: every pattern has examples", () => {
  for (const label of labels) {
    it(`${label} has a positive and a negative example, and each of its patterns matches a positive`, () => {
      const corpus = corpusFor(label);
      assert.ok(corpus, `no corpus entry for ${label}`);
      assert.ok(corpus.source.trim(), `${label}: no source cited`);
      assert.ok(corpus.positives.length > 0, `${label}: no positive example`);
      assert.ok(corpus.negatives.length > 0, `${label}: no negative example`);
      SECRET_PATTERNS.forEach((pattern, index) => {
        if (pattern.label !== label) return;
        const hit = corpus.positives.some((p) =>
          new RegExp(pattern.re.source, pattern.re.flags).test(p.text),
        );
        assert.ok(
          hit,
          `${label}: pattern #${index} (${pattern.re.source.slice(0, 40)}…) matches no positive`,
        );
      });
    });
  }

  it("names only labels that exist", () => {
    const unknown = SECRET_PATTERN_CORPUS.map((c) => c.label).filter((l) => !labels.includes(l));
    assert.deepEqual(unknown, []);
  });
});

describe("secret pattern corpus: verdicts", () => {
  for (const corpus of SECRET_PATTERN_CORPUS) {
    it(`${corpus.label}: positives are reported and redacted, negatives are not reported`, () => {
      const wrong: string[] = [];
      for (const p of corpus.positives) {
        if (!reports(p.text, corpus.label)) wrong.push(`missed: ${p.why}`);
        if (redactSecrets(p.text) === p.text) wrong.push(`not redacted: ${p.why}`);
      }
      for (const n of corpus.negatives) {
        if (reports(n.text, corpus.label)) wrong.push(`reported: ${n.why}`);
      }
      assert.deepEqual(wrong, []);
    });
  }
});

describe("secret pattern corpus: its source holds no credential-shaped string", () => {
  it("kit's own patterns find nothing in the corpus file", () => {
    const source = readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "src",
        "utils",
        "redactSecrets-corpus.test-support.ts",
      ),
      "utf8",
    );
    assert.deepEqual(findSecrets(source), []);
  });
});

describe("stateless ghs_ token pattern", () => {
  it("scans a long run of near-misses in linear time", () => {
    // A first draft of the pattern, with an uncapped `[A-Za-z0-9_-]{10,}` run after `ghs_<id>_`,
    // rescanned to the end of the run from every `-ghs_1_`: 13 s on 210 KB. Requiring `eyJ` and capping each JWT run bounds it.
    for (const payload of ["-ghs_1_".repeat(30000), "-ghs_1_eyJ".repeat(20000)]) {
      const t0 = process.hrtime.bigint();
      redactSecrets(payload);
      findSecrets(payload);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      assert.ok(
        ms < 1000,
        `${payload.slice(0, 10)}… scanned in ${ms.toFixed(0)}ms, possible ReDoS`,
      );
    }
  });
});
