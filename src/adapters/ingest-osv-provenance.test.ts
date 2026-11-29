import assert from "node:assert/strict";
import { it } from "node:test";
import { dedupKey, runScanners, SCANNERS, suppressBaselined } from "../scanners.js";
import { toSarif } from "../sbom.js";
import { ingestStrict } from "./ingest.js";

const ADVISORY = "CVE-2099-0001";
const targets = [
  { name: "fixture-core", version: "1.2.3", file: "core/package-lock.json" },
  { name: "fixture-addon", version: "2.0.0", file: "addon/package-lock.json" },
];
const vulnerabilities = [{ id: ADVISORY, summary: "Synthetic advisory" }];
const results = targets.map(({ name, version, file }) => ({
  source: { path: file, type: "lockfile" },
  packages: [{ package: { name, version, ecosystem: "npm" }, vulnerabilities }],
}));
const sources = targets.map(({ name, version, file }) => ({
  package: { name, version, ecosystem: "npm" },
  severity: "high",
  evidence: { status: "missing", reported: [{ file, pattern: ADVISORY }] },
}));

function readOsv(report: unknown[]) {
  const imported = ingestStrict("osv", JSON.stringify({ results: report }));
  assert.ok(imported.ok);
  return imported;
}

async function runOsv(report: unknown[]) {
  const osv = SCANNERS.find(({ id }) => id === "osv-scanner");
  assert.ok(osv);
  return runScanners(
    {
      resolve: async () => "test-osv",
      run: async () => ({
        stdout: JSON.stringify({ results: report }),
        exitCode: 1,
        ok: false,
        evidence: { status: "complete", fileCount: report.length },
      }),
      hasEnv: () => true,
      detect: () => true,
    },
    [osv],
  );
}

it("keeps advisory, package version and source bound together in strict OSV import", () => {
  const imported = readOsv(results);
  assert.equal(imported.coverage, undefined);
  assert.deepEqual(
    imported.findings.flatMap(({ findingSources }) => findingSources),
    sources,
  );
});

it("keeps each package source when a scanner merges one advisory and when SARIF round-trips", async () => {
  const { runs, merged } = await runOsv(results);
  assert.equal(runs[0].status, "ran");
  assert.equal(runs[0].findings, 2);
  assert.equal(merged.length, 1);
  assert.equal(dedupKey(merged[0]), ADVISORY);
  assert.equal(suppressBaselined(merged, new Set([ADVISORY])).suppressed, 1);
  assert.deepEqual(merged[0].findingSources, sources);
  const exported = JSON.stringify(toSarif(merged));
  assert.ok(!exported.includes("startLine"));
  const imported = ingestStrict("sarif", exported);
  assert.ok(imported.ok);
  assert.equal(imported.coverage, undefined);
  assert.deepEqual(imported.findings[0].findingSources, sources);
});

it("distinguishes an omitted OSV source from a malformed source and keeps both readable findings", () => {
  const omitted = readOsv([{ ...results[0], source: undefined }]);
  assert.equal(omitted.coverage, undefined);
  assert.deepEqual(omitted.findings[0].sourceEvidence, {
    status: "missing",
    reported: [{ pattern: ADVISORY }],
  });

  const malformed = readOsv([
    results[0],
    { ...results[1], source: { ...results[1].source, type: 5 } },
  ]);
  assert.equal(malformed.coverage, "partial");
  assert.equal(malformed.reportGap, "malformed");
  assert.equal(malformed.findings.length, 2);
  assert.deepEqual(malformed.findings[0].findingSources, [sources[0]]);
  assert.deepEqual(malformed.findings[1].findingSources, [
    {
      ...sources[1],
      evidence: { status: "invalid", reported: [{ pattern: ADVISORY }] },
    },
  ]);
});

it("preserves a validated OSV checkout revision when no package name is reported", () => {
  const revision = "cafedead".repeat(5);
  const imported = readOsv([
    {
      source: { path: "source.json", type: "git" },
      packages: [{ package: { commit: revision }, vulnerabilities }],
    },
  ]);
  assert.equal(imported.coverage, undefined);
  assert.deepEqual(imported.findings[0].findingSources, [
    {
      severity: "high",
      revision,
      evidence: { status: "missing", reported: [{ file: "source.json", pattern: ADVISORY }] },
    },
  ]);
});

it("keeps an unscoped versionless Go replacement outside verified inventory", () => {
  const report = JSON.stringify({
    results: [
      {
        source: { path: "go.mod", type: "lockfile" },
        packages: [{ package: { name: "./local", ecosystem: "Go", version: "" } }],
      },
    ],
  });
  const flat = ingestStrict("osv", report);
  assert.equal(flat.ok, false);
  if (!flat.ok) assert.equal(flat.reportGap, "malformed");
});

it("retains a valid SARIF package source alongside a malformed source extension", () => {
  const report = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "kit" } },
        results: [
          {
            ruleId: ADVISORY,
            properties: {
              "sandstreamKit/findingSources": [
                sources[0],
                { ...sources[1], package: { ...sources[1].package, version: 5 } },
              ],
            },
          },
        ],
      },
    ],
  });
  const imported = ingestStrict("sarif", report);
  assert.ok(imported.ok);
  assert.equal(imported.coverage, "partial");
  assert.equal(imported.reportGap, "malformed");
  assert.deepEqual(imported.findings[0].findingSources, [sources[0]]);
});
