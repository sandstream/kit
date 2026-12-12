import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { patchFindings } from "./patch-findings.js";
import { osvFinding } from "./osv-summary.js";
import { readOsvReport } from "./osv-report.js";
import type { SecurityCheckResult } from "./security-types.js";

const pkg = { name: "@scope/demo", version: "2.0.0", ecosystem: "npm" };
const row: SecurityCheckResult = {
  status: "warn",
  category: "supply-chain",
  name: "osv-scanner (deps)",
  detail: "untrusted MAL-2026-99",
};
const unknown = { name: "?", version: "?", ecosystem: "?", advisory: "?", risk: "review" };

describe("patchFindings", () => {
  it("keeps each OSV advisory with its package and limits malware to the marked one", () => {
    const packages = [
      { package: pkg, vulnerabilities: [{ id: "MAL-2026-1" }, { id: "GHSA-1234-abcd-4567" }] },
      { package: { ...pkg, version: "2.1.0" }, vulnerabilities: [{ id: "CVE-2026-1000" }] },
    ];
    const scan = osvFinding(row.name, readOsvReport(JSON.stringify({ results: [{ packages }] })));
    assert.deepEqual(patchFindings([scan, scan]), [
      { ...pkg, risk: "malware", advisory: "MAL-2026-1" },
      { ...pkg, risk: "review", advisory: "GHSA-1234-abcd-4567" },
      { ...pkg, version: "2.1.0", risk: "review", advisory: "CVE-2026-1000" },
    ]);
  });

  it("retains partial and missing data without copying unsafe labels or free text", () => {
    const evidence = { status: "missing" as const, reported: [{ pattern: "MAL-2026-77" }] };
    const source = { package: { ...pkg, name: "bad\nlabel", version: "0".repeat(300) }, evidence };
    const partial: SecurityCheckResult = {
      ...row,
      scanIncomplete: true,
      didNotRun: true,
      hasFindings: true,
    };
    const affected = [{ name: "other", version: "0.1.0" }];
    const hit = { ...partial, findingSources: [source], affected };
    assert.deepEqual(patchFindings([partial]), [unknown]);
    assert.deepEqual(patchFindings([hit]), [
      { ...unknown, ecosystem: "npm", advisory: "MAL-2026-77", risk: "malware" },
      { ...unknown, ...affected[0] },
    ]);
  });
  it("skips policy checks, absent findings, scanner failures and clean results", () => {
    const hit = { ...row, affected: [pkg] };
    assert.deepEqual(
      patchFindings([
        row,
        { ...hit, status: "pass" },
        { ...hit, status: "skip" },
        { ...hit, category: "governance" },
        { ...hit, name: "license check [api]" },
        { ...row, name: "runtime: node", hasFindings: true },
        { ...row, didNotRun: true, scanIncomplete: true },
      ]),
      [],
    );
  });
});
