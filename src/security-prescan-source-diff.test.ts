import assert from "node:assert/strict";
import { it } from "node:test";
import type { FindingSource } from "./reported-source-evidence.js";
import { splitGitleaksOccurrences } from "./security-prescan-source-diff.js";
import type { PrescanFinding } from "./security-prescan.js";

function source(revision: string, file: string, line: number, pattern: string): FindingSource {
  return {
    severity: "critical",
    revision,
    evidence: { status: "located", locations: [{ file, line, pattern }] },
  };
}

function finding(timestamp: string, ...findingSources: FindingSource[]): PrescanFinding {
  return {
    repo: "synthetic-repo",
    category: "secret-leak",
    severity: "critical",
    detail: "Gitleaks reported a fixture finding",
    timestamp,
    hasFindings: true,
    findingSources,
    expectedReportedFindingCount: findingSources.length,
    evidenceStatus: "complete",
  };
}

const first = source("a".repeat(40), "src/old.txt", 2, "rule-a");
const other = source("b".repeat(64), "src/other.txt", 3, "rule-b");
const added = source("a".repeat(40), "src/old.txt", 2, "rule-c");
const earliest = "2026-11-27T08:00:00Z";
const recent = "2026-11-27T09:00:00Z";

it("retains added and unchanged positive evidence from a partial latest run", () => {
  const before = finding(earliest, first, other);
  const matched = { ...first, revision: "A".repeat(40) };
  const after: PrescanFinding = { ...finding(recent, added, matched), evidenceStatus: "partial" };
  const split = splitGitleaksOccurrences(before, after);
  assert.deepEqual(split, {
    added: { ...finding(recent, added), evidenceStatus: "partial" },
    unchanged: { ...finding(recent, matched), evidenceStatus: "partial" },
    absent: finding(earliest, other),
  });
  assert.deepEqual(after.findingSources, [added, matched]);
});

it("treats sources as a multiset and retains input order for each projection", () => {
  const duplicate = { ...first, severity: undefined };
  const before = finding(earliest, first, other, duplicate, added);
  const after = finding(recent, added, first);
  assert.deepEqual(splitGitleaksOccurrences(before, after), {
    added: undefined,
    unchanged: finding(recent, added, first),
    absent: finding(earliest, other, duplicate),
  });
  assert.deepEqual(splitGitleaksOccurrences(after, before), {
    added: finding(earliest, other, duplicate),
    unchanged: finding(earliest, first, added),
    absent: undefined,
  });
});

it("compares exact Git file names, rule identifiers, lines and revisions", () => {
  const baseline = source("a".repeat(40), "src/Exact  Case.txt", 2, "rule-a");
  const changes = [
    source("a".repeat(40), "src/Exact Case.txt", 2, "rule-a"),
    source("a".repeat(40), "src/exact  Case.txt", 2, "rule-a"),
    source("a".repeat(40), "src/Exact  Case.txt", 3, "rule-a"),
    source("a".repeat(40), "src/Exact  Case.txt", 2, "rule-A"),
    source("b".repeat(40), "src/Exact  Case.txt", 2, "rule-a"),
  ];
  const before = finding(earliest, baseline);
  const after = finding(recent, ...changes);
  assert.deepEqual(splitGitleaksOccurrences(before, after), {
    added: after,
    unchanged: undefined,
    absent: before,
  });
});

it("leaves legacy and unverifiable sources for the caller to report honestly", () => {
  const before = finding(earliest, first);
  const clean = finding(recent, other);
  const candidates: PrescanFinding[] = [
    { ...clean, findingSources: undefined, expectedReportedFindingCount: undefined },
    { ...clean, expectedReportedFindingCount: 2 },
    { ...clean, repo: "other-synthetic-repo" },
    { ...clean, category: "gitignore-holes" },
    finding(recent, { evidence: { status: "missing", reported: [{ pattern: "rule-a" }] } }),
    finding(recent, source("a".repeat(12), "src/old.txt", 2, "rule-a")),
    finding(recent, source("a".repeat(40), "/src/old.txt", 2, "rule-a")),
    finding(recent, source("a".repeat(40), "src/../old.txt", 2, "rule-a")),
    finding(recent, source("a".repeat(40), "src/old.txt", 0, "rule-a")),
    finding(recent, other, source("a".repeat(40), "src/old.txt", 2, "not a rule")),
  ];
  for (const row of candidates) {
    assert.equal(splitGitleaksOccurrences(before, row), undefined);
  }
});
