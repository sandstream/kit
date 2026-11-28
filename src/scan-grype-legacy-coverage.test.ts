import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { toSarif } from "./sbom.js";
import { settleScanner } from "./scan-result.js";
import { readGrypeDirectoryCoverage, runGrypeDirectory } from "./scan-grype-coverage.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const LEGACY_LOCK = "package-lock.json";
const LEGACY_PACKAGE = "fixture-pkg";
const LEGACY_VERSION = "1.0.0";
const LEGACY_ADVISORY = "fixture-advisory";

function legacyLock(slot: string, version: string, siblings = {}) {
  return {
    lockfileVersion: 1,
    dependencies: {
      outer: { version: "1.0.0", dependencies: { [slot]: { version } } },
      ...siblings,
    },
  };
}

function legacyGrypeInventory(root: string, name: string) {
  const purlName = name.split("/").map(encodeURIComponent).join("/");
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: {
      component: { type: "file", name: root },
      tools: { components: [{ name: "grype" }] },
    },
    components: [
      {
        type: "library",
        name,
        version: LEGACY_VERSION,
        "bom-ref": "pkg",
        purl: `pkg:npm/${purlName}@${LEGACY_VERSION}`,
        properties: [{ name: "syft:location:0:path", value: `/${LEGACY_LOCK}` }],
      },
    ],
    vulnerabilities: [{ id: LEGACY_ADVISORY, affects: [{ ref: "pkg" }] }],
  };
}

async function scanLegacyLock(
  lock: ReturnType<typeof legacyLock> | string,
  {
    name = LEGACY_PACKAGE,
    replace,
  }: { name?: string; replace?: "changed" | "same" | "modern" } = {},
) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-grype-legacy-lock-")));
  const scanner = {
    id: "grype",
    bin: "grype",
    args: ["dir:."],
    format: "sarif",
    evidence: "grype-directory",
  } as const;
  const file = join(root, LEGACY_LOCK);
  const text =
    typeof lock === "string" ? lock : JSON.stringify(lock, null, 2).replaceAll("\n", "\r\n");
  const rule = `${LEGACY_ADVISORY}-${name}`;
  try {
    writeFileSync(file, text);
    const process = await runGrypeDirectory(root, [...scanner.args], async (args) => {
      const declaration = args.at(-1) ?? "";
      assert.ok(declaration.startsWith("cyclonedx-json="));
      writeFileSync(
        declaration.slice("cyclonedx-json=".length),
        JSON.stringify(legacyGrypeInventory(root, name)),
      );
      if (replace) {
        const next = join(root, "replacement.json");
        writeFileSync(next, legacyReplacement(replace, text));
        renameSync(next, file);
      }
      return {
        ok: true,
        stdout: JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "grype" } },
              results: [
                {
                  ruleId: rule,
                  level: "error",
                  message: { text: `Package ${name}, version ${LEGACY_VERSION} was found` },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: `/${LEGACY_LOCK}` },
                        region: { startLine: 1 },
                      },
                    },
                  ],
                },
              ],
            },
          ],
        }),
      };
    });
    const { run, findings } = settleScanner({ ...scanner, args: [...scanner.args] }, process);
    assert.equal(findings?.length, 1);
    const finding = findings?.[0];
    assert.ok(finding);
    assert.equal(finding.name, "grype: " + rule);
    assert.equal(finding.status, "fail");
    assert.equal(finding.severity, "high");
    return { run, finding, rule };
  } finally {
    await rmTemp(root);
  }
}

function legacyReplacement(kind: "changed" | "same" | "modern", text: string): string {
  if (kind === "changed") return "\r\n" + text;
  if (kind === "same") return text;
  return JSON.stringify({
    lockfileVersion: 3,
    packages: { "": {}, ["node_modules/" + LEGACY_PACKAGE]: { version: LEGACY_VERSION } },
  });
}

function assertLegacyReportOnly(result: Awaited<ReturnType<typeof scanLegacyLock>>) {
  const { run, finding, rule } = result;
  assert.equal(run.status, "ran");
  assert.deepEqual(finding.sourceEvidence, {
    status: "missing",
    reported: [{ file: LEGACY_LOCK, pattern: rule }],
  });
}

it("locates the exact legacy Grype package across nested versions", async () => {
  const lock = legacyLock(LEGACY_PACKAGE, LEGACY_VERSION, {
    [LEGACY_PACKAGE]: { version: "2.0.0" },
  });
  const { run, finding, rule } = await scanLegacyLock(lock);
  const source = {
    status: "located",
    locations: [{ file: LEGACY_LOCK, line: 7, pattern: rule }],
  };
  assert.equal(run.status, "ran");
  assert.deepEqual(finding.sourceEvidence, source);
  const imported = ingestStrict("sarif", JSON.stringify(toSarif([finding])));
  assert.ok(imported.ok);
  assert.deepEqual(imported.findings[0]?.sourceEvidence, source);
});

it("preserves legacy Grype finding labels when the version or location is ambiguous", async () => {
  const cases = [
    legacyLock(LEGACY_PACKAGE, LEGACY_VERSION, { [LEGACY_PACKAGE]: { version: LEGACY_VERSION } }),
    legacyLock(LEGACY_PACKAGE, "2.0.0"),
    legacyLock(LEGACY_PACKAGE, "^1.0.0"),
    [
      '{"lockfileVersion": 1, "dependencies": {"outer": {',
      '  "version": "1.0.0", "dependencies": {',
      '    "fixture-pkg": {"version": "2.0.0"},',
      '    "\\u0066ixture-pkg": {"version": "1.0.0"}',
      "  }",
      "}}}",
    ].join("\r\n"),
  ];
  for (const lock of cases) {
    assertLegacyReportOnly(await scanLegacyLock(lock));
  }
});

it("attributes a legacy scoped alias only to its effective package identity", async () => {
  const name = "@fixture/real";
  const alias = legacyLock(LEGACY_PACKAGE, `npm:${name}@${LEGACY_VERSION}`);
  const exact = await scanLegacyLock(alias, { name });
  assert.equal(exact.run.status, "ran");
  assert.deepEqual(exact.finding.sourceEvidence, {
    status: "located",
    locations: [{ file: LEGACY_LOCK, line: 7, pattern: exact.rule }],
  });

  assertLegacyReportOnly(await scanLegacyLock(alias));
});

it("keeps a legacy Grype finding without a line after a lockfile replacement", async () => {
  const lock = legacyLock(LEGACY_PACKAGE, LEGACY_VERSION);
  for (const replace of ["changed", "same", "modern"] as const) {
    assertLegacyReportOnly(await scanLegacyLock(lock, { replace }));
  }
});

it("keeps the legacy Grype file label when only an unbound report is read", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-grype-legacy-unbound-")));
  try {
    const lock = legacyLock(LEGACY_PACKAGE, LEGACY_VERSION);
    writeFileSync(join(root, LEGACY_LOCK), JSON.stringify(lock));
    const report = JSON.stringify(legacyGrypeInventory(root, LEGACY_PACKAGE));
    const coverage = readGrypeDirectoryCoverage(report, root);
    assert.ok(coverage.status === "complete");
    assert.deepEqual(coverage.requiredFindings?.[0], {
      name: `grype: ${LEGACY_ADVISORY}-${LEGACY_PACKAGE}`,
      packageName: LEGACY_PACKAGE,
      version: LEGACY_VERSION,
      sourceFiles: [LEGACY_LOCK],
    });
  } finally {
    await rmTemp(root);
  }
});
