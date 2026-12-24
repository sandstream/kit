import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseSarif } from "./ingest-sarif.js";
import { ingestStrict } from "./ingest.js";

describe("parseSarif: result kind", () => {
  const log = (results: unknown[]) =>
    JSON.stringify({ runs: [{ tool: { driver: { name: "dast" } }, results }] });

  it("reads a pass, notApplicable or informational result as no failure", () => {
    const out = parseSarif(
      log([
        { ruleId: "checked-ok", kind: "pass", level: "none" },
        { ruleId: "not-relevant", kind: "notApplicable" },
        { ruleId: "fyi", kind: "informational", level: "note" },
      ]),
    );
    assert.deepEqual(out, []);
    const strict = ingestStrict("sarif", log([{ ruleId: "checked-ok", kind: "pass" }]));
    assert.ok(strict.ok && strict.findings.length === 0);
  });

  it("counts an unrated level none result as information, and keeps every rated one", () => {
    const rated = { properties: { "security-severity": "1" } };
    const results = [
      { ruleId: "tech", kind: "open", level: "none" },
      { ruleId: "tech2", level: "none" },
      { ruleId: "rated", kind: "open", level: "none", ...rated },
      { ruleId: "failed", kind: "fail", level: "none" },
      { ruleId: "no-level", kind: "open" },
    ];
    const outcome = ingestStrict("sarif", log(results));
    assert.ok(outcome.ok);
    assert.equal(outcome.informational, 2);
    const names = ["dast: rated", "dast: failed", "dast: no-level"];
    assert.deepEqual(
      outcome.findings.map((f) => f.name),
      names,
    );
  });

  it("keeps failures and records review as a warning", () => {
    const out = parseSarif(
      log([
        { ruleId: "a", kind: "fail", level: "error" },
        { ruleId: "b", kind: "open", level: "note" },
        { ruleId: "c", kind: "review" },
        { ruleId: "d" },
        { ruleId: "e", kind: "pass" },
      ]),
    );
    assert.deepEqual(
      out.map((f) => [f.name, f.status]),
      [
        ["dast: a", "fail"],
        ["dast: b", "fail"],
        ["dast: c", "warn"],
        ["dast: d", "fail"],
      ],
    );
  });
});

const log = (results: unknown[]) =>
  JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "t" } }, results }] });

describe("ingestStrict: SARIF review and suppressions", () => {
  it("reads the five SARIF result states as two findings, one of them a warning", () => {
    const outcome = ingestStrict(
      "sarif",
      log([
        { ruleId: "R0", kind: "pass", message: { text: "pass" } },
        { ruleId: "R0", kind: "notApplicable", message: { text: "na" } },
        { ruleId: "R0", kind: "review", message: { text: "review" } },
        {
          ruleId: "R0",
          level: "error",
          message: { text: "sup" },
          suppressions: [{ status: "accepted", justification: "Synthetic data fixture" }],
        },
        {
          ruleId: "R0",
          level: "error",
          message: { text: "unchanged" },
          baselineState: "unchanged",
        },
      ]),
    );
    assert.ok(outcome.ok);
    assert.deepEqual(
      outcome.findings.map((f) => [f.detail, f.status]),
      [
        ["review", "warn"],
        ["unchanged", "fail"],
      ],
    );
    assert.equal(outcome.suppressed, 1);
    assert.equal(outcome.coverage, undefined);
  });

  it("suppresses only when all marks are accepted and justified", () => {
    const outcome = ingestStrict(
      "sarif",
      log([
        { ruleId: "none", suppressions: [{ kind: "inSource", justification: "Synthetic data" }] },
        {
          ruleId: "accepted",
          suppressions: [
            { status: "accepted", justification: " Synthetic data " },
            { justification: "Synthetic fixture" },
          ],
        },
        { ruleId: "review", suppressions: [{ status: "underReview" }] },
        { ruleId: "rejected", suppressions: [{ status: "rejected" }] },
        { ruleId: "mixed", suppressions: [{ status: "accepted" }, { status: "rejected" }] },
        { ruleId: "empty", suppressions: [] },
      ]),
    );
    assert.ok(outcome.ok);
    assert.deepEqual(
      outcome.findings.map((f) => [f.name, f.status]),
      [
        ["t: review", "fail"],
        ["t: rejected", "fail"],
        ["t: mixed", "fail"],
        ["t: empty", "fail"],
      ],
    );
    assert.equal(outcome.suppressed, 2);
    assert.equal(outcome.unjustifiedSuppressions, undefined);
    const plain = ingestStrict("sarif", log([{ ruleId: "x" }]));
    assert.ok(plain.ok && plain.suppressed === undefined);
  });
});

it("keeps findings when any accepted suppression lacks a valid justification", () => {
  const cases = [
    [{ status: "accepted" }],
    [{ justification: "       " }],
    [{ justification: "short" }],
    [{ justification: 12345678 }],
    [{ justification: "Synthetic data" }, {}],
  ];
  const outcome = ingestStrict(
    "sarif",
    log(cases.map((suppressions, i) => ({ ruleId: `R${i}`, level: "error", suppressions }))),
  );
  assert.ok(outcome.ok);
  assert.equal(outcome.findings.length, cases.length);
  assert.ok(outcome.findings.every((finding) => finding.status === "fail"));
  assert.equal(outcome.suppressed, undefined);
  assert.equal(outcome.unjustifiedSuppressions, cases.length);
  assert.equal(outcome.coverage, undefined);
});

it("leaves out a source comment suppression without a reason and counts it", () => {
  // Semgrep 1.184.0 writes `// nosemgrep` and `// nosemgrep: rule-id` as `[{ kind: "inSource" }]`.
  const outcome = ingestStrict(
    "sarif",
    log([
      { ruleId: "R0", level: "error", suppressions: [{ kind: "inSource" }] },
      { ruleId: "R1", level: "error", suppressions: [{ kind: "external" }] },
      { ruleId: "R2", level: "error", suppressions: [{ kind: "inSource" }, { kind: "external" }] },
      { ruleId: "R3", level: "error", suppressions: [{ kind: "inSource", status: "rejected" }] },
    ]),
  );
  assert.ok(outcome.ok);
  assert.deepEqual(
    outcome.findings.map((f) => [f.name, f.status]),
    [
      ["t: R1", "fail"],
      ["t: R2", "fail"],
      ["t: R3", "fail"],
    ],
  );
  assert.equal(outcome.suppressed, undefined);
  assert.equal(outcome.inSourceSuppressions, 1);
  assert.equal(outcome.unjustifiedSuppressions, 2);
});
