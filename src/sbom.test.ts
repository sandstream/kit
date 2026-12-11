import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ingestStrict } from "./adapters/ingest.js";
import { runScanners } from "./scanners.js";
import { CBOM_FORMAT_NOTE, lockComponents, toCycloneDX, toSpdx, toSarif } from "./sbom.js";
import { scanCryptoText } from "./crypto-inventory.js";
import type { LockPkg } from "./supply-chain.js";
import type { SecurityCheckResult } from "./security-types.js";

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

describe("toCycloneDX with a crypto inventory (kit sbom --cbom)", () => {
  const uses = scanCryptoText(
    `generateKeyPairSync("rsa", { modulusLength: 1024 });\ncreateHash("md5");\ncreateHash("md5");\ncreateCipheriv("des-ede3-cbc", k, iv);\ncreateECDH("prime256v1");\ncreateCipheriv("aes-256-gcm", k, iv);\n`,
    "src/app.js",
  );
  type Asset = {
    type: string;
    name: string;
    "bom-ref": string;
    cryptoProperties: { assetType: string; algorithmProperties: Record<string, unknown> };
    evidence: { occurrences: { location: string; line: number; additionalContext: string }[] };
    properties: { name: string; value: string }[];
  };
  const bom = toCycloneDX(lockComponents(lockPkgs), uses) as {
    specVersion: string;
    metadata: { properties: { name: string; value: string }[] };
    components: Asset[];
  };
  const asset = (name: string) => bom.components.find((x) => x.name === name) as Asset;

  it("writes 1.6 with the libraries first and one cryptographic asset per algorithm", () => {
    assert.equal(bom.specVersion, "1.6");
    assert.deepEqual(
      bom.components.map((x) => `${x.type} ${x.name}`),
      [
        "library lodash",
        "library zod",
        "cryptographic-asset 3DES-CBC",
        "cryptographic-asset AES-256-GCM",
        "cryptographic-asset ECDH prime256v1",
        "cryptographic-asset MD5",
        "cryptographic-asset RSA-1024",
      ],
    );
    assert.deepEqual(bom.metadata.properties, [
      { name: "kit:cbom-format", value: CBOM_FORMAT_NOTE },
    ]);
    assert.match(CBOM_FORMAT_NOTE, /not yet published; this format may change/);
  });

  it("records primitive, mode, size, curve, quantum level and each occurrence's file:line", () => {
    assert.deepEqual(asset("3DES-CBC").cryptoProperties, {
      assetType: "algorithm",
      algorithmProperties: { primitive: "block-cipher", mode: "cbc" },
    });
    assert.deepEqual(asset("RSA-1024").cryptoProperties.algorithmProperties, {
      primitive: "pke",
      parameterSetIdentifier: "1024",
      nistQuantumSecurityLevel: 0,
    });
    assert.deepEqual(asset("ECDH prime256v1").cryptoProperties.algorithmProperties, {
      primitive: "key-agree",
      curve: "prime256v1",
      nistQuantumSecurityLevel: 0,
    });
    assert.deepEqual(asset("AES-256-GCM").cryptoProperties.algorithmProperties, {
      primitive: "ae",
      mode: "gcm",
      parameterSetIdentifier: "256",
    });
    assert.deepEqual(asset("MD5").evidence.occurrences, [
      { location: "src/app.js", line: 2, additionalContext: "createHash" },
      { location: "src/app.js", line: 3, additionalContext: "createHash" },
    ]);
    assert.equal(asset("MD5")["bom-ref"], "crypto:md5:hash");
    assert.deepEqual(asset("MD5").properties, [
      { name: "kit:crypto-status", value: "broken" },
      { name: "kit:crypto-reason", value: "MD5 collisions are practical" },
    ]);
  });

  it("keeps the plain SBOM at 1.5 with no cryptographic assets", () => {
    const plain = toCycloneDX(lockComponents(lockPkgs)) as {
      specVersion: string;
      metadata?: unknown;
    };
    assert.equal(plain.specVersion, "1.5");
    assert.equal(plain.metadata, undefined);
  });
});

describe("kit sbom --cbom status against kit's 3072-bit floor", () => {
  it("marks an RSA-2048 key under kit's 3072-bit floor, and RSA-3072 as quantum-vulnerable", () => {
    const sized = scanCryptoText(
      `generateKeyPairSync("rsa", { modulusLength: 2048 });\ngenerateKeyPairSync("rsa", { modulusLength: 3072 });\n`,
      "k.ts",
    );
    const doc = toCycloneDX([], sized) as {
      components: { name: string; properties: { value: string }[] }[];
    };
    assert.deepEqual(
      doc.components.map((x) => [x.name, x.properties[0]?.value]),
      [
        ["RSA-2048", "under-floor"],
        ["RSA-3072", "quantum-vulnerable"],
      ],
    );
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
