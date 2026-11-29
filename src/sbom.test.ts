import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ingestStrict } from "./adapters/ingest.js";
import { exitGateFinding } from "./scan-exit-gate.js";
import { runScanners } from "./scanners.js";
import { lockComponents, toCycloneDX, toSpdx, toSarif } from "./sbom.js";
import type { LockPkg } from "./supply-chain.js";
import type { SecurityCheckResult } from "./check-security.js";

const lockPkgs: LockPkg[] = [
  { path: "node_modules/lodash", name: "lodash", version: "4.17.21" },
  { path: "node_modules/lodash", name: "lodash", version: "4.17.21" }, // dup
  { path: "node_modules/zod", name: "zod", version: "3.23.0" },
  { path: "node_modules/x", name: "x" }, // no version → skipped
];

describe("lockComponents", () => {
  it("dedupes, drops versionless, sorts by name", () => {
    const comps = lockComponents(lockPkgs);
    assert.deepEqual(comps, [
      { name: "lodash", version: "4.17.21" },
      { name: "zod", version: "3.23.0" },
    ]);
  });
});

describe("toCycloneDX", () => {
  it("emits CycloneDX with purls", () => {
    const bom = toCycloneDX(lockComponents(lockPkgs)) as {
      bomFormat: string;
      components: { purl: string }[];
    };
    assert.equal(bom.bomFormat, "CycloneDX");
    assert.equal(bom.components.length, 2);
    assert.equal(bom.components[0].purl, "pkg:npm/lodash@4.17.21");
  });
});

describe("toSpdx", () => {
  it("emits SPDX packages with purl externalRefs", () => {
    const doc = toSpdx(lockComponents(lockPkgs)) as {
      spdxVersion: string;
      packages: { versionInfo: string; externalRefs: { referenceLocator: string }[] }[];
    };
    assert.equal(doc.spdxVersion, "SPDX-2.3");
    assert.equal(doc.packages.length, 2);
    assert.equal(doc.packages[0].externalRefs[0].referenceLocator, "pkg:npm/lodash@4.17.21");
  });
});

describe("toSarif", () => {
  const findings: SecurityCheckResult[] = [
    {
      category: "dependency",
      name: "lodash CVE-x",
      status: "fail",
      detail: "proto pollution",
      severity: "high",
      rule: {
        id: "OWASP-A06",
        source: "owasp",
        ref: "https://owasp.org/x",
        title: "Vuln Components",
      },
    },
    { category: "exposure", name: "minor", status: "warn", detail: "meh", severity: "low" },
  ];
  it("maps findings to SARIF results + rules with severity/level", () => {
    const sarif = toSarif(findings) as {
      version: string;
      runs: {
        tool: { driver: { name: string; rules: unknown[] } };
        results: { ruleId: string; level: string }[];
      }[];
    };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "kit");
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(sarif.runs[0].results[0].level, "error"); // high → error
    assert.equal(sarif.runs[0].results[1].level, "note"); // low → note
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
  });
});

it("preserves distinct scanner identities at the same location without exporting private fingerprints", async () => {
  const privateFingerprints = [
    "fixture-private-fingerprint-0c07177",
    "fixture-private-fingerprint-f1129d8",
  ];
  const report = JSON.stringify({
    runs: [
      {
        tool: { driver: { name: "fixture" } },
        results: privateFingerprints.map((primary) => ({
          ruleId: "fixture-rule",
          kind: "review",
          message: { text: "Synthetic review" },
          fingerprints: { primary },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: "src/fixture.ts" },
                region: { startLine: 8 },
              },
            },
          ],
        })),
      },
    ],
  });
  const { merged, runs } = await runScanners(
    {
      resolve: async (bin) => bin,
      run: async () => ({ ok: true, stdout: report }),
      hasEnv: () => true,
      detect: () => true,
    },
    [{ id: "fixture", bin: "fixture", args: [], format: "sarif" }],
  );
  assert.equal(merged.length, 2);
  const exported = JSON.stringify(toSarif(merged, true, runs));
  assert.doesNotMatch(exported, /fixture-private-fingerprint/);
  const replay = ingestStrict("sarif", exported);
  assert.ok(replay.ok);
  assert.equal(replay.coverage, undefined);
  assert.equal(replay.findings.length, 2);
  assert.deepEqual(
    replay.findings.map(({ status, sourceEvidence }) => ({ status, sourceEvidence })),
    merged.map(({ status, sourceEvidence }) => ({ status, sourceEvidence })),
  );
});

it("keeps a generated export rule ID separate from missing source evidence", () => {
  const native = ingestStrict(
    "sarif",
    JSON.stringify({
      runs: [
        {
          tool: { driver: { name: "fixture" } },
          results: [{ message: { text: "Synthetic unidentified result" } }],
        },
      ],
    }),
  );
  assert.ok(native.ok);
  assert.equal(native.coverage, "partial");
  assert.deepEqual(native.findings[0].sourceEvidence, { status: "missing" });
  const exported = JSON.stringify(toSarif(native.findings, false));
  assert.match(exported, /"ruleId":"fixture: \(rule\)"/);
  const replay = ingestStrict("sarif", exported);
  assert.ok(replay.ok);
  assert.equal(replay.coverage, "partial");
  assert.equal(replay.findings[0].scanIncomplete, true);
  assert.deepEqual(replay.findings[0].sourceEvidence, { status: "missing" });
});

it("does not turn a scanner transport diagnostic into reported source evidence", () => {
  const failure = exitGateFinding({ id: "socket" }, { ok: false, stdout: "" }, false);
  assert.equal(failure.sourceEvidence, undefined);
  assert.equal(failure.findingSources, undefined);
  const replay = ingestStrict("sarif", JSON.stringify(toSarif([failure], false)));
  assert.ok(replay.ok);
  assert.equal(replay.coverage, "partial");
  assert.deepEqual(replay.findings[0].sourceEvidence, { status: "missing" });
});
