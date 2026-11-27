import assert from "node:assert/strict";
import { it } from "node:test";
import {
  diffReports,
  renderDiff,
  type PrescanFinding,
  type PrescanReport,
} from "./security-prescan.js";

const root = "/r";
const first = "/r/a";
const second = "/r/b";
const now = "2026-06-09T00:00:00Z";

function report(entries: Omit<PrescanFinding, "timestamp">[]): PrescanReport {
  return {
    startedAt: now,
    finishedAt: now,
    root,
    repoCount: new Set(entries.map(({ repo }) => repo)).size,
    findings: entries.map((entry) => ({ ...entry, timestamp: now })),
  };
}

const leak = {
  repo: first,
  category: "secret-leak",
  detail: "gitleaks reported leaks (see report)",
  severity: "critical",
} as const;
const incomplete = {
  repo: first,
  category: "secret-leak-incomplete",
  detail: "scanner did not complete",
  severity: "high",
} as const;

it("keeps previous leaks unresolved only for repos with incomplete Gitleaks coverage", () => {
  const baseline = report([
    leak,
    { ...leak, repo: second },
    { repo: first, category: "gitignore-holes", detail: "missing patterns", severity: "high" },
  ]);
  const latest = report([incomplete]);
  const diff = diffReports(baseline, latest);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(
    diff.removed.map(({ repo, category }) => [repo, category]),
    [
      [second, "secret-leak"],
      [first, "gitignore-holes"],
    ],
  );
  assert.deepEqual(diff.coverageGaps, latest.findings);
  assert.match(renderDiff(diff), /Unverified Gitleaks coverage/);
});

it("keeps repeated skips visible without counting them as findings or fixes", () => {
  const skipped = report([
    { repo: first, category: "secret-leak-skipped", severity: "info", detail: "tool unavailable" },
  ]);
  const diff = diffReports(skipped, skipped);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unchanged, []);
  assert.deepEqual(diff.coverageGaps, skipped.findings);
  assert.doesNotMatch(renderDiff(diff), /No drift/);
});

it("keeps a reported finding even when the same run has a coverage gap", () => {
  const latest = report([leak, incomplete]);
  const diff = diffReports(report([]), latest);
  assert.deepEqual(diff.added, latest.findings.slice(0, 1));
  assert.deepEqual(diff.coverageGaps, latest.findings.slice(1));
});
