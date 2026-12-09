import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, it } from "node:test";
import { createCliContractFixture } from "../cli-contract.test-support.js";

// `kit ingest cloudflare-audit` on canned run directories. Shape-only: every record, unit and
// status below is a neutral placeholder, never a real finding.

let fixture: ReturnType<typeof createCliContractFixture>;
beforeEach(() => {
  fixture = createCliContractFixture();
});
afterEach(() => fixture.cleanup());

const auditStep = (kind: string, file: string, line: number) => ({
  kind,
  file,
  line,
  scope: "fixture",
  description: "fixture",
});
const cloudflareAudit = [
  {
    verdict: "confirmed",
    fingerprint: "public-confirmed",
    title: "Confirmed fixture",
    trace: [auditStep("entrypoint", "src/a.ts", 1), auditStep("sink", "src/b.ts", 9)],
    severity: { overall_severity: "critical" },
  },
  {
    verdict: "needs_validation",
    fingerprint: "public-unverified",
    title: "Unverified fixture",
    trace: [auditStep("entrypoint", "src/c.ts", 3)],
  },
  {
    verdict: "rejected",
    fingerprint: "public-rejected",
    title: "Rejected fixture",
    trace: [auditStep("sink", "src/d.ts", 4)],
  },
];

const COMPLETE = { run_id: "run-1", run_status: "complete" };
const COVERED = [
  { coverage_id: "unit-a", status: "covered" },
  { coverage_id: "unit-b", status: "out_of_scope" },
];

interface RunFiles {
  findings?: unknown;
  metadata?: unknown;
  ledger?: unknown;
}

/** A run directory as the skill writes it. A file left `undefined` is not written. */
function runDir(files: RunFiles, name = "run"): string {
  const dir = join(fixture.cwd, name);
  mkdirSync(dir, { recursive: true });
  const put = (file: string, value: unknown) => {
    if (value === undefined) return;
    const text = typeof value === "string" ? value : JSON.stringify(value);
    writeFileSync(join(dir, file), text);
  };
  put("findings.json", files.findings);
  put("run-metadata.json", files.metadata);
  put("coverage-ledger.json", files.ledger);
  return name;
}

const completeRun = (findings: unknown) =>
  join(runDir({ findings, metadata: COMPLETE, ledger: COVERED }), "findings.json");

function ingest(target: string) {
  return fixture.run(["ingest", "cloudflare-audit", target, "--json"]);
}

/** The run fails: exit 1, a partial evidence status, and the gap named, whatever was found. */
function assertFailedRun(result: ReturnType<typeof ingest>, why: RegExp) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  const output = JSON.parse(result.stdout);
  assert.equal(output.ok, false);
  assert.equal(output.reportGap, "partial");
  assert.match(output.error, /Cloudflare audit run is not complete/);
  assert.match(output.error, why);
  return output;
}

it("cloudflare-audit: imports confirmed and unverified records and counts rejected ones", () => {
  const file = completeRun(cloudflareAudit);
  const before = fixture.snapshot();
  const result = ingest(file);
  assert.equal(result.status, 0, result.stderr);
  const output = JSON.parse(result.stdout);
  assert.equal(output.count, 2);
  assert.deepEqual(
    output.findings.map((f: { status: string; severity: string }) => [f.status, f.severity]),
    [
      ["fail", "critical"],
      ["warn", "low"],
    ],
  );
  assert.equal(output.findings[0].detail, "Confirmed fixture (src/b.ts:9)");
  assert.equal(output.coverage, undefined);
  assert.deepEqual(
    output.findings.map((f: { sourceEvidence: unknown }) => f.sourceEvidence),
    [
      {
        status: "located",
        locations: [
          { file: "src/a.ts", line: 1, pattern: "cloudflare-audit-entrypoint" },
          { file: "src/b.ts", line: 9, pattern: "cloudflare-audit-sink" },
        ],
      },
      {
        status: "located",
        locations: [{ file: "src/c.ts", line: 3, pattern: "cloudflare-audit-entrypoint" }],
      },
    ],
  );
  assert.doesNotMatch(result.stdout, /public-rejected/);
  assert.match(result.stderr, /1 candidate\(s\) the audit rejected were counted, not ingested/);
  assert.deepEqual(fixture.snapshot(), before);
});

it("cloudflare-audit: a complete run directory reads the same as its findings.json", () => {
  const dir = runDir({ findings: [], metadata: COMPLETE, ledger: COVERED });
  const byDir = ingest(dir);
  const byFile = ingest(join(dir, "findings.json"));
  assert.equal(byDir.status, 0, byDir.stderr);
  assert.equal(JSON.parse(byDir.stdout).count, 0);
  assert.equal(byDir.stdout, byFile.stdout);
});

it("cloudflare-audit: refuses a report kit cannot read instead of reporting it clean", () => {
  const result = ingest(
    completeRun([
      { ...cloudflareAudit[0], severity: { overall_severity: "public-fixture-secret" } },
    ]),
  );
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.equal(JSON.parse(result.stdout).reportGap, "malformed");
  assert.match(JSON.parse(result.stdout).error, /invalid Cloudflare audit report/);
  assert.doesNotMatch(result.stdout + result.stderr, /public-fixture-secret/);
});

it("cloudflare-audit: retains an independent finding when a peer record is invalid", () => {
  const result = ingest(completeRun([null, cloudflareAudit[0]]));
  assert.equal(result.status, 0, result.stderr);
  const output = JSON.parse(result.stdout);
  assert.equal(output.coverage, "partial");
  assert.equal(output.reportGap, "malformed");
  assert.deepEqual(
    output.findings.map((finding: { name: string }) => finding.name),
    ["cloudflare-audit: public-confirmed"],
  );
});

it("cloudflare-audit: an incomplete run fails even beside a valid findings.json", () => {
  const metadata = {
    run_id: "run-1",
    run_status: "incomplete",
    incomplete_reason: "validation_budget_exhausted",
  };
  for (const findings of [[], cloudflareAudit]) {
    const dir = runDir({ findings, metadata, ledger: COVERED });
    assertFailedRun(ingest(join(dir, "findings.json")), /run_status is "incomplete"/);
    assertFailedRun(ingest(dir), /validation_budget_exhausted/);
  }
});

it("cloudflare-audit: a findings.json without run-metadata.json is a failed run", () => {
  const dir = runDir({ findings: [], ledger: COVERED });
  assertFailedRun(ingest(join(dir, "findings.json")), /run-metadata\.json is missing/);
  const unreadable = runDir({ findings: [], metadata: "not json", ledger: COVERED }, "garbled");
  assertFailedRun(ingest(unreadable), /run-metadata\.json is not a JSON object/);
});

it("cloudflare-audit: an unknown or absent run_status is a failed run", () => {
  const statuses: unknown[] = ["in_progress", "done", "public-fixture-secret", 1, null, undefined];
  statuses.forEach((run_status, i) => {
    const metadata =
      run_status === undefined ? { run_id: "run-1" } : { run_id: "run-1", run_status };
    const dir = runDir({ findings: [], metadata, ledger: COVERED }, `run-${i}`);
    const result = ingest(dir);
    assertFailedRun(result, /run_status is /);
    assert.doesNotMatch(result.stdout + result.stderr, /public-fixture-secret/);
  });
});

it("cloudflare-audit: deferred and blocked ledger units fail the run and are named", () => {
  const ledger = [
    { coverage_id: "unit-a", status: "covered" },
    { coverage_id: "unit-b", status: "deferred" },
    { coverage_id: "unit-c", status: "blocked" },
  ];
  for (const findings of [[], cloudflareAudit]) {
    const result = ingest(runDir({ findings, metadata: COMPLETE, ledger }));
    assertFailedRun(
      result,
      /2 coverage unit\(s\) unfinished: unit-b \(deferred\), unit-c \(blocked\)/,
    );
    assert.doesNotMatch(JSON.parse(result.stdout).error, /unit-a/);
  }
});

it("cloudflare-audit: a complete run without a readable coverage ledger is a failed run", () => {
  assertFailedRun(
    ingest(runDir({ findings: [], metadata: COMPLETE })),
    /coverage-ledger\.json is missing/,
  );
  assertFailedRun(
    ingest(runDir({ findings: [], metadata: COMPLETE, ledger: { units: [] } }, "object")),
    /coverage-ledger\.json is not an array/,
  );
});

const INCOMPLETE = { run_id: "run-1", run_status: "incomplete", incomplete_reason: "budget_spent" };

it("cloudflare-audit: an incomplete run still shows its findings, as a floor, and exits 1", () => {
  const dir = runDir({ findings: [cloudflareAudit[0]], metadata: INCOMPLETE, ledger: COVERED });
  const output = assertFailedRun(ingest(dir), /budget_spent/);
  assert.equal(output.count, 1);
  assert.equal(output.coverage, "partial");
  assert.deepEqual(
    output.findings.map((f: { name: string; status: string }) => [f.name, f.status]),
    [["cloudflare-audit: public-confirmed", "fail"]],
  );
  const text = fixture.run(["ingest", "cloudflare-audit", dir]);
  assert.equal(text.status, 1, text.stdout + text.stderr);
  assert.match(text.stderr, /Cloudflare audit run is not complete: run_status is "incomplete"/);
  assert.match(text.stderr, /a floor, not the whole picture/);
  assert.match(text.stdout, /CRITICAL\s+cloudflare-audit: public-confirmed/);
});

it("cloudflare-audit: an incomplete run with a findings.json kit cannot parse still fails", () => {
  const dir = runDir({ findings: "not json", metadata: INCOMPLETE, ledger: COVERED });
  const output = assertFailedRun(ingest(dir), /budget_spent/);
  assert.equal(output.findings, undefined);
});
