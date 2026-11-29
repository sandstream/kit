import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { toSarif } from "./sbom.js";
import { runGrypeSbom } from "./scan-grype-coverage.js";
import { settleScanner } from "./scan-result.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const component = {
  type: "library",
  "bom-ref": "scanned-component",
  purl: "pkg:maven/example.real/common@1.0.0",
  name: "common",
  version: "1.0.0",
};
const artifact = {
  id: component["bom-ref"],
  purl: component.purl,
  name: "common",
  version: "1.0.0",
};
const decoy = {
  ...component,
  "bom-ref": "other-component",
  purl: "pkg:maven/example.other/common@1.0.0",
};
const advisory = "example-advisory";
const rule = `${advisory}-common`;
const file = "module/target/bom.json";
const unavailable = { status: "missing", reported: [{ pattern: rule }] };

function bomText(components: object[]): string {
  return [
    "{",
    '  "bomFormat": "CycloneDX",',
    '  "specVersion": "1.6",',
    '  "components": [',
    components.map((entry) => `    ${JSON.stringify(entry)}`).join(",\r\n"),
    "  ]",
    "}",
  ].join("\r\n");
}

async function scanFixture(options: {
  text?: string;
  match?: Partial<typeof artifact>;
  claimedFile?: string;
  change?: boolean;
}) {
  const root = mkdtempSync(join(tmpdir(), "kit-grype-sbom-position-"));
  const expected = join(root, "module", "target", "bom.json");
  const scanner = {
    id: "grype-sbom:module",
    bin: "grype",
    args: [`sbom:${file}`],
    format: "sarif",
    evidence: "grype-sbom",
  } as const;
  try {
    mkdirSync(join(root, "module", "target"), { recursive: true });
    writeFileSync(expected, options.text ?? bomText([decoy, component]));
    const result = {
      ruleId: rule,
      level: "error",
      message: { text: "Package common, version 1.0.0 was found" },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: options.claimedFile ?? "" },
            region: { startLine: 1 },
          },
        },
      ],
    };
    const process = await runGrypeSbom(root, [...scanner.args], async (argv) => {
      writeFileSync(
        argv.at(-1)!.slice(5),
        JSON.stringify({
          source: { type: "sbom-file", target: expected },
          matches: [
            { vulnerability: { id: advisory }, artifact: { ...artifact, ...options.match } },
          ],
        }),
      );
      if (options.change) writeFileSync(expected, "\n" + bomText([decoy, component]));
      return {
        ok: true,
        stdout: JSON.stringify({
          version: "2.1.0",
          runs: [{ tool: { driver: { name: "grype" } }, results: [result] }],
        }),
      };
    });
    return settleScanner({ ...scanner, args: [...scanner.args] }, process);
  } finally {
    await rmTemp(root);
  }
}

it("locates the exact Maven package in the scanned SBOM and preserves that line in SARIF", async () => {
  const expected = { status: "located", locations: [{ file, line: 6, pattern: rule }] };
  const result = await scanFixture({});
  assert.equal(result.run.status, "ran");
  assert.equal(result.findings?.[0]?.status, "fail");
  assert.deepEqual(result.findings?.[0]?.sourceEvidence, expected);
  const exported = ingestStrict("sarif", JSON.stringify(toSarif(result.findings ?? [])));
  assert.ok(exported.ok);
  assert.deepEqual(exported.findings[0]?.sourceEvidence, expected);
});

it("keeps active findings without assigning lines to incomplete or conflicting component identities", async () => {
  const cases = [
    { match: { id: "missing-reference" } },
    { match: { purl: decoy.purl } },
    { match: { id: "" } },
    { text: bomText([{ ...decoy, "bom-ref": component["bom-ref"] }, component]) },
    { text: bomText([{ ...decoy, components: [component] }, component]) },
    { text: "{}" },
  ];
  for (const options of cases) {
    const result = await scanFixture(options);
    assert.equal(result.findings?.[0]?.status, "fail");
    assert.deepEqual(result.findings?.[0]?.sourceEvidence, unavailable);
  }
});

it("retains findings after an SBOM change or an unsupported scanner source claim", async () => {
  for (const options of [
    { change: true },
    { claimedFile: "module/pom.xml" },
    { claimedFile: file },
  ]) {
    const result = await scanFixture(options);
    assert.equal(result.run.status, "partial");
    assert.equal(result.findings?.[0]?.status, "fail");
    assert.deepEqual(result.findings?.[0]?.sourceEvidence, unavailable);
  }
});
