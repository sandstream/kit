import assert from "node:assert/strict";
import { mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import type { ScanOutcome } from "./bumblebee.js";
import {
  checkBumblebee,
  checkBumblebeeCatalogStale,
  prepareBumblebee,
} from "./security-prescan-bumblebee.js";
import { runPrescan } from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "prescan-bumblebee-"));
  const bin = join(root, "fixture-scanner");
  const catalog = join(root, "catalog.json");
  const previousBin = process.env.KIT_BUMBLEBEE_BIN;
  const previousCatalog = process.env.KIT_BUMBLEBEE_CATALOG;
  process.env.KIT_BUMBLEBEE_BIN = bin;
  process.env.KIT_BUMBLEBEE_CATALOG = root;
  t.after(() => {
    if (previousBin === undefined) delete process.env.KIT_BUMBLEBEE_BIN;
    else process.env.KIT_BUMBLEBEE_BIN = previousBin;
    if (previousCatalog === undefined) delete process.env.KIT_BUMBLEBEE_CATALOG;
    else process.env.KIT_BUMBLEBEE_CATALOG = previousCatalog;
    rmTemp(root);
  });
  return { root, bin, catalog };
}

const exposure = {
  severity: "high",
  ecosystem: "npm",
  packageName: "example",
  version: "1.2.3",
  catalogName: "Example advisory",
  catalogId: "example-advisory",
  sourceFile: "package-lock.json",
  evidence: "example",
};

const completed: ScanOutcome = {
  findings: [],
  status: "complete",
  timedOut: false,
  summarySeen: true,
  packagesScanned: 1,
};

async function prepare(root: string) {
  const install = await prepareBumblebee(root, [], { allowDownload: false });
  assert.ok(install);
  return install;
}

it("reports unavailable Bumblebee only when the selected checks use it", async (t) => {
  const { root } = fixture(t);
  const opts = { root, deep: true, persist: false };
  const selected = await runPrescan({ ...opts, onlyChecks: ["bumblebee"] });
  assert.equal(selected.findings.length, 1);
  assert.equal(selected.findings[0].category, "bumblebee-coverage");
  assert.equal(selected.findings[0].evidenceStatus, "unavailable");
  assert.equal(selected.findings[0].didNotRun, true);
  assert.match(selected.findings[0].detail, /Bumblebee scan unavailable/);
  const skipped = await runPrescan({ ...opts, onlyChecks: ["different-check"] });
  assert.deepEqual(skipped.findings, []);
});

it("preserves readable findings alongside incomplete scanner coverage", async (t) => {
  const { root, bin, catalog } = fixture(t);
  writeFileSync(bin, "scanner");
  writeFileSync(catalog, "{}");
  const mediumMatch = {
    ...exposure,
    severity: "medium",
    packageName: "other",
    catalogId: "other-advisory",
    sourceFile: "app/package-lock.json",
  };
  const result = await checkBumblebee(root, await prepare(root), async () => ({
    ...completed,
    findings: [{ ...exposure, severity: "unknown" }, mediumMatch],
    gap: { status: "malformed", reason: "invalid record" },
  }));
  assert.equal(result.witness, undefined);
  assert.deepEqual(
    result.rows.map(({ category, evidenceStatus, didNotRun }) => [
      category,
      evidenceStatus,
      didNotRun,
    ]),
    [
      ["supply-chain", undefined, undefined],
      ["supply-chain", undefined, undefined],
      ["bumblebee-coverage", "malformed", undefined],
    ],
  );
  assert.match(result.rows[0].detail, /npm\/example@1\.2\.3 matches catalog Example advisory/);
  assert.equal(result.rows[0].severity, "high");
  assert.equal(result.rows[1].severity, "medium");
  assert.deepEqual(
    result.rows
      .slice(0, 2)
      .map(({ hasFindings, expectedReportedFindingCount, findingSources }) => ({
        hasFindings,
        expectedReportedFindingCount,
        findingSources,
      })),
    [exposure, mediumMatch].map((match) => ({
      hasFindings: true,
      expectedReportedFindingCount: 1,
      findingSources: [
        {
          severity: match.severity,
          package: { ecosystem: "npm", name: match.packageName, version: "1.2.3" },
          evidence: {
            status: "missing",
            reported: [{ file: match.sourceFile, pattern: match.catalogId }],
          },
        },
      ],
    })),
  );
});

it("keeps the Bumblebee finding when neither reported source label is usable", async (t) => {
  const { root, bin, catalog } = fixture(t);
  writeFileSync(bin, "scanner");
  writeFileSync(catalog, "{}");
  const result = await checkBumblebee(root, await prepare(root), async () => ({
    ...completed,
    findings: [{ ...exposure, catalogId: "catalog\0fixture", sourceFile: "lock\0file.json" }],
  }));
  assert.equal(result.witness?.repo, root);
  assert.equal(result.rows.length, 1);
  assert.equal(result.rows[0].hasFindings, true);
  assert.equal(result.rows[0].expectedReportedFindingCount, 1);
  assert.deepEqual(result.rows[0].findingSources, [
    {
      severity: "high",
      package: { ecosystem: "npm", name: "example", version: "1.2.3" },
      evidence: { status: "invalid", reported: [{ pattern: "bumblebee" }] },
    },
  ]);
});

it("reports stale catalog coverage when the catalog advisory is not selected", async (t) => {
  const { root, bin, catalog } = fixture(t);
  writeFileSync(bin, "scanner");
  writeFileSync(catalog, "{}");
  const old = new Date(Date.now() - 100 * 86_400_000);
  utimesSync(catalog, old, old);
  const install = await prepare(root);
  const result = await checkBumblebee(root, install, async () => ({
    ...completed,
    findings: [exposure],
  }));
  assert.equal(result.witness, undefined);
  assert.equal(result.rows[0].category, "supply-chain");
  assert.equal(result.rows[1].evidenceStatus, "stale");
  assert.equal(result.rows[1].didNotRun, undefined);
  const [advisory] = checkBumblebeeCatalogStale(install, root);
  assert.equal(advisory.category, "bumblebee-catalog-stale");
  assert.equal(advisory.evidenceStatus, "stale");
});

it("binds comparable coverage to unchanged scanner and catalog bytes", async (t) => {
  const { root, bin, catalog } = fixture(t);
  writeFileSync(bin, "scanner");
  writeFileSync(catalog, "{}");
  const scan = async () => completed;
  const install = await prepare(root);
  const first = await checkBumblebee(root, install, scan);
  assert.equal(first.witness?.repo, root);
  assert.match(first.witness?.catalog ?? "", /^[0-9a-f]{64}$/);
  assert.deepEqual(await checkBumblebee(root, install, scan), first);

  writeFileSync(catalog, '{"changed":true}');
  const changed = await checkBumblebee(root, install, scan);
  assert.equal(changed.witness, undefined);
  assert.equal(changed.rows[0].evidenceStatus, "partial");
  const refreshed = await checkBumblebee(root, await prepare(root), scan);
  assert.match(refreshed.witness?.catalog ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(refreshed.witness?.catalog, first.witness?.catalog);

  writeFileSync(bin, "scanner 2");
  const upgraded = await checkBumblebee(root, await prepare(root), scan);
  assert.match(upgraded.witness?.catalog ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(upgraded.witness?.catalog, refreshed.witness?.catalog);
});
