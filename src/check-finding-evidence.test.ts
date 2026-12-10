import assert from "node:assert/strict";
import { it } from "node:test";

import { checkFindingEvidence } from "./check-finding-evidence.js";
import { securityCheckToJson } from "./check-run.js";
import { gateStatus, type SecurityCheckResult } from "./check-security.js";
import type { FindingSource } from "./reported-source-evidence.js";

const ruleSource: FindingSource = {
  severity: "high",
  evidence: {
    status: "located",
    locations: [{ file: "firestore.rules", line: 7, pattern: "firebase-public-allow" }],
  },
};
const finding = {
  name: "firebase security rules",
  category: "exposure",
  status: "fail",
  detail: "Found an open rule",
  hasFindings: true,
} satisfies SecurityCheckResult;

it("flags a finding whose required locations are missing from check JSON", () => {
  const result = securityCheckToJson({ ...finding, expectedLocatedFindingCount: 1 });
  assert.equal(result.status, "fail");
  assert.equal(result.hasFindings, true);
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.didNotRun, true);
  assert.equal(result.findingSources, undefined);
});

it("keeps the available finding when another expected location is missing", () => {
  const result = securityCheckToJson({
    ...finding,
    expectedLocatedFindingCount: 2,
    findingSources: [ruleSource],
  });
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.findingSources, [ruleSource]);
});

it("makes a missing location an incomplete check before the verdict is computed", () => {
  const checked = checkFindingEvidence({
    ...finding,
    status: "warn",
    expectedLocatedFindingCount: 1,
    findingSources: [],
  });
  assert.equal(gateStatus(checked), "fail");
  assert.equal(gateStatus(checked, { lenient: true }), "warn");
  assert.equal(checked.hasFindings, true);
  assert.deepEqual(checkFindingEvidence(checked), checked);
});

it("rejects malformed locations and preserves a valid sibling in the same finding", () => {
  const result = securityCheckToJson({
    ...finding,
    findingSources: [
      {
        ...ruleSource,
        evidence: {
          status: "located",
          locations: [
            { file: "firestore.rules", line: 0, pattern: "firebase-public-allow" },
            { file: "firestore.rules", line: 7, pattern: "firebase-public-allow" },
          ],
        },
      },
    ],
  });
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.findingSources, [ruleSource]);
});

it("preserves report-only findings and their labels", () => {
  const reported: FindingSource = {
    evidence: { status: "missing", reported: [{ file: "package-lock.json", pattern: "GHSA-id" }] },
  };
  const result = securityCheckToJson({ ...finding, name: "npm audit", findingSources: [reported] });
  assert.equal(result.scanIncomplete, undefined);
  assert.deepEqual(result.findingSources, [reported]);
});

it("rejects unsafe reported labels without losing a validated line or safe labels", () => {
  assert.equal(ruleSource.evidence.status, "located");
  const result = securityCheckToJson({
    ...finding,
    expectedLocatedFindingCount: 1,
    findingSources: [
      {
        ...ruleSource,
        evidence: {
          ...ruleSource.evidence,
          reported: [
            { file: "unsafe\tpath", pattern: "GHSA-first" },
            { file: "valid  path.json", pattern: "invalid\nlabel" },
            {},
          ],
        },
      },
    ],
  });
  assert.equal(result.status, "fail");
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.didNotRun, true);
  assert.deepEqual(result.findingSources, [
    {
      ...ruleSource,
      evidence: {
        ...ruleSource.evidence,
        reported: [{ pattern: "GHSA-first" }, { file: "valid  path.json" }],
      },
    },
  ]);
});

it("rejects unsupported report-only shapes and preserves valid archive evidence", () => {
  const archiveEvidence = { file: "dist/app.asar", byteOffset: 55, pattern: "stripe-key" };
  const result = securityCheckToJson({
    ...finding,
    sourceEvidence: JSON.parse('{"status":"missing","reported":{"pattern":"GHSA-id"}}'),
    findingSources: [
      {
        archiveEvidence,
        evidence: JSON.parse('{"status":"missing","reported":[null,{"pattern":"valid","line":3}]}'),
      },
    ],
  });
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.didNotRun, true);
  assert.deepEqual(result.sourceEvidence, { status: "invalid" });
  assert.deepEqual(result.findingSources, [
    {
      archiveEvidence,
      evidence: { status: "invalid", reported: [{ pattern: "valid" }] },
    },
  ]);
});

it("rejects text coordinates under an unlocated source and keeps safe labels", () => {
  const reported = [{ file: "report.json" }];
  const contradictory: FindingSource["evidence"] = {
    status: "missing",
    reported,
    ...{ locations: [{ file: "unexpected.rules", line: 42 }] },
  };
  const row: SecurityCheckResult = { ...finding, sourceEvidence: contradictory };
  const result = securityCheckToJson(row);

  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.sourceEvidence, { status: "invalid", reported });
  const checked = checkFindingEvidence(row);
  assert.deepEqual(checkFindingEvidence(checked), checked);
});

it("requires the declared source line when other findings come from a report", () => {
  const reported: FindingSource = {
    evidence: { status: "missing", reported: [{ pattern: "GHSA-id" }] },
  };
  const row: SecurityCheckResult = {
    ...finding,
    expectedLocatedFindingCount: 1,
    expectedReportedFindingCount: 1,
    findingSources: [ruleSource, reported],
  };
  const complete = securityCheckToJson(row);
  assert.equal(complete.scanIncomplete, undefined);
  assert.deepEqual(complete.findingSources, [ruleSource, reported]);

  const incomplete = securityCheckToJson({ ...row, findingSources: [reported, reported] });
  assert.equal(incomplete.scanIncomplete, true);
  assert.equal(incomplete.didNotRun, true);
  assert.deepEqual(incomplete.findingSources, [reported, reported]);

  const unlabeled: FindingSource = { evidence: { status: "missing" } };
  const unusable: FindingSource = {
    evidence: { status: "missing", reported: [{ pattern: " " }] },
  };
  const archived: FindingSource = {
    ...reported,
    archiveEvidence: { file: "dist/app.asar", byteOffset: 55, pattern: "stripe-key" },
  };
  for (const source of [unlabeled, unusable, archived]) {
    const result = securityCheckToJson({ ...row, findingSources: [ruleSource, source] });
    assert.equal(result.scanIncomplete, true);
  }
});

it("preserves a ruleless location on a check without required patterns", () => {
  const evidence: FindingSource["evidence"] = {
    status: "located",
    locations: [{ file: "rules/example  file.rules", line: 7 }],
  };
  const result = securityCheckToJson({ ...finding, sourceEvidence: evidence });
  assert.equal(result.scanIncomplete, undefined);
  assert.deepEqual(result.sourceEvidence, evidence);
});

it("marks a required pattern as incomplete and keeps its file and line", () => {
  const location: FindingSource = {
    evidence: { status: "located", locations: [{ file: "firestore.rules", line: 7 }] },
  };
  const result = securityCheckToJson({
    ...finding,
    expectedLocatedFindingCount: 1,
    findingSources: [location],
  });
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.findingSources, [location]);
});

it("does not let an archive position stand in for an expected source line", () => {
  const archive: FindingSource = {
    evidence: { status: "missing", reported: [{ file: "dist/app.asar", pattern: "stripe-key" }] },
    archiveEvidence: { file: "dist/app.asar", byteOffset: 55, pattern: "stripe-key" },
  };
  const result = securityCheckToJson({
    ...finding,
    expectedLocatedFindingCount: 1,
    expectedArchiveFindingCount: 1,
    findingSources: [archive, archive],
  });
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.findingSources?.[0].archiveEvidence?.byteOffset, 55);
});

it("drops an invalid archive offset without losing the same finding's valid line", () => {
  const result = securityCheckToJson({
    ...finding,
    findingSources: [
      {
        ...ruleSource,
        archiveEvidence: { file: "dist/app.asar", byteOffset: -1, pattern: "stripe-key" },
      },
    ],
  });
  assert.equal(result.scanIncomplete, true);
  assert.deepEqual(result.findingSources, [ruleSource]);
});
