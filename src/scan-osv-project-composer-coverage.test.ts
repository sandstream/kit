import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it } from "node:test";
import { OSV_EXITS } from "./osv-report.js";
import { checkOsvScanner } from "./osv-source-check.js";
import { runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const required = { requiredScanners: [scanner.id] };
const lockfile = "composer.lock";
const production = { name: "fixture/production", version: "v1.2.3" };
const development = { name: "fixture/development", version: "2.4.0" };
const extra = { name: "fixture/extra", version: "3.1.0" };

type PackageVersion = typeof production;
type InstallSource = { type?: string; reference?: string; url?: string };
type LockedPackage = PackageVersion & { dist?: InstallSource; source?: InstallSource };
type ReportedPackage = {
  package: PackageVersion & { ecosystem: string; commit?: string };
  vulnerabilities?: { id: string }[];
};

function lock(packages: LockedPackage[], dev: LockedPackage[] = []): string {
  return JSON.stringify({ packages, "packages-dev": dev });
}

function versioned(pkg: PackageVersion, commit?: string): ReportedPackage {
  return { package: { ...pkg, ecosystem: "Packagist", commit } };
}

function source(path: string, ...packages: ReportedPackage[]) {
  return { source: { path, type: "lockfile" }, packages };
}

function report(results: ReturnType<typeof source>[], exitCode = 0) {
  return { ok: exitCode === 0, exitCode, stdout: JSON.stringify({ results }), stderr: "" };
}

async function workspace(files: Record<string, string>, use: (root: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), "kit-osv-composer-project-"));
  try {
    const root = await realpath(directory);
    for (const [label, content] of Object.entries(files)) {
      const file = join(root, label);
      await mkdir(dirname(file), { recursive: true });
      await writeFile(file, content);
    }
    await use(root);
  } finally {
    rmTemp(directory);
  }
}

async function checkAndScan(root: string, result: ReturnType<typeof report>) {
  const [check, process] = await Promise.all([
    checkOsvScanner(root, {
      resolve: async () => "fixture-osv",
      exec: async (command, args, options) => {
        assert.equal(command, "fixture-osv");
        assert.equal(options?.cwd, root);
        assert.ok(args.includes("--all-packages"));
        return result;
      },
    }),
    runOsvWithCoverage(
      root,
      scanner.args,
      async (args, cwd) => {
        assert.equal(cwd, root);
        assert.ok(args.includes("--all-packages"));
        return result;
      },
      false,
    ),
  ]);
  return { check, scan: settleScanner(scanner, process) };
}

function expectCoverage(
  { check, scan }: Awaited<ReturnType<typeof checkAndScan>>,
  gap?: "partial" | "malformed" | "missing" | "unsupported",
) {
  assert.equal(check.status, gap ? "warn" : "pass", check.detail);
  assert.equal(check.evidenceStatus, gap ?? "complete-empty", check.detail);
  assert.equal(Boolean(check.scanIncomplete), Boolean(gap));
  assert.equal(scan.run.status, gap ? "partial" : "ran", scan.run.reason);
  assert.equal(scan.run.reportGap, gap, scan.run.reason);
  assert.equal(scanHealthGate([scan.run], required).ok, !gap);
}

it("requires exact production and development packages in each named Composer lockfile", () =>
  workspace(
    { [lockfile]: lock([production], [development]), "nested/composer.lock": lock([development]) },
    async (root) => {
      const prod = versioned(production);
      const dev = versioned(development);
      const sibling = source(join(root, "nested", lockfile), dev);
      const wrong = versioned({ ...production, version: "1.2.3" });
      const incomplete = [
        [],
        [prod],
        [dev],
        [wrong, dev],
        [prod, dev, versioned(extra)],
        [prod, dev, dev],
      ];
      for (const packages of incomplete) {
        const result = await checkAndScan(root, report([source(lockfile, ...packages), sibling]));
        expectCoverage(result, "partial");
      }
      expectCoverage(await checkAndScan(root, report([source(lockfile, prod, dev), sibling])));
    },
  ));

it("preserves a Composer advisory when another locked package was omitted", () =>
  workspace({ [lockfile]: lock([production], [development]) }, async (root) => {
    const advisory = "CVE-2099-0009";
    const finding = { ...versioned(production), vulnerabilities: [{ id: advisory }] };
    const result = report([source(lockfile, finding)], OSV_EXITS.findings);
    const partial = await checkAndScan(root, result);

    expectCoverage(partial, "partial");
    assert.equal(partial.check.hasFindings, true);
    assert.deepEqual(
      partial.check.findingSources?.map(({ package: pkg }) => pkg),
      [{ ...production, ecosystem: "Packagist" }],
    );
    assert.deepEqual(
      partial.scan.findings?.map(({ name }) => name),
      [`${production.name}@${production.version}: ${advisory}`],
    );
  }));

it("requires a named scanner result even when both Composer package groups are empty", () =>
  workspace({ [lockfile]: lock([]) }, async (root) => {
    expectCoverage(await checkAndScan(root, report([source(lockfile)])));
    expectCoverage(
      await checkAndScan(root, { ok: false, exitCode: OSV_EXITS.noTarget, stdout: "", stderr: "" }),
      "missing",
    );
  }));

it("rejects malformed Composer groups and duplicate keys or package names", async (t) => {
  const cases = [
    ["missing production group", '{"packages-dev":[]}'],
    ["missing development group", '{"packages":[]}'],
    ["null development group", '{"packages":[],"packages-dev":null}'],
    ["duplicate JSON key", '{"packages":[],"packag\\u0065s":[],"packages-dev":[]}'],
    ["duplicate package name across groups", lock([production], [production])],
  ];
  for (const [label, content] of cases) {
    await t.test(label, () =>
      workspace({ [lockfile]: content }, async (root) => {
        expectCoverage(await checkAndScan(root, report([source(lockfile)])), "malformed");
      }),
    );
  }
});

it("matches the exact Composer dist revision that OSV reports alongside the version", () => {
  const revision = "1".repeat(40);
  const wrong = "2".repeat(40);
  const pinned = {
    ...production,
    dist: { type: "zip", reference: revision },
    source: { type: "git", url: "git@fixture.invalid:example/package.git", reference: revision },
  };
  const dotted = { ...development, dist: { type: "zip", reference: development.version } };
  return workspace({ [lockfile]: lock([pinned, dotted]) }, async (root) => {
    const dev = versioned(development);
    for (const claimed of [versioned(production), versioned(production, wrong)]) {
      expectCoverage(await checkAndScan(root, report([source(lockfile, claimed, dev)])), "partial");
    }
    expectCoverage(
      await checkAndScan(root, report([source(lockfile, versioned(production, revision), dev)])),
    );
  });
});

it("rejects unresolved Composer branch versions and local path packages", async (t) => {
  const cases = [
    { ...production, version: "dev-main" },
    { ...production, version: "1.x-dev" },
    { ...production, dist: { type: "path" } },
  ];
  for (const pkg of cases) {
    const label = "dist" in pkg ? "local path package" : pkg.version;
    await t.test(label, () =>
      workspace({ [lockfile]: lock([pkg]) }, async (root) => {
        const reported = versioned({ name: pkg.name, version: pkg.version });
        const result = await checkAndScan(root, report([source(lockfile, reported)]));
        expectCoverage(result, "unsupported");
      }),
    );
  }
});

it("requires compatible version tags and distribution and checkout revisions", async (t) => {
  const revision = "1".repeat(40);
  const differentRevision = "2".repeat(40);
  const examples = [
    {
      label: "different source revision",
      fields: { dist: { reference: revision }, source: { reference: differentRevision } },
      claim: versioned(production, revision),
    },
    {
      label: "different distribution tag",
      fields: { dist: { reference: "v0.1.0" } },
      claim: versioned(production),
    },
    {
      label: "local archive URL",
      fields: { dist: { type: "zip", url: "file:///composer-fixture/source.zip" } },
      claim: versioned(production),
    },
  ];
  for (const { label, fields, claim } of examples) {
    await t.test(label, () =>
      workspace({ [lockfile]: lock([{ ...production, ...fields }]) }, async (root) => {
        expectCoverage(await checkAndScan(root, report([source(lockfile, claim)])), "unsupported");
      }),
    );
  }
});

it("rejects a Composer lockfile replaced during the scan even if its bytes match", () => {
  const content = lock([production]);
  return workspace({ [lockfile]: content }, async (root) => {
    const process = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => {
        const replacement = join(root, "composer.replacement");
        await writeFile(replacement, content);
        await rename(replacement, join(root, lockfile));
        return report([source(lockfile, versioned(production))]);
      },
      false,
    );
    const { run } = settleScanner(scanner, process);
    assert.equal(run.status, "partial", run.reason);
    assert.equal(run.reportGap, "partial", run.reason);
    assert.equal(scanHealthGate([run], required).ok, false);
  });
});
