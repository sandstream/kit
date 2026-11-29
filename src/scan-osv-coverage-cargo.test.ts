import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it } from "node:test";

import { runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const GO_DEPENDENCY = "example.invalid/proof-package";
const source = (path: string, findings = false) => ({
  source: { path, type: "lockfile" },
  packages: [
    {
      package: { name: GO_DEPENDENCY, version: "1.0.0", ecosystem: "Go" },
      ...(findings ? { vulnerabilities: [{ id: "test-advisory", summary: "Test finding" }] } : {}),
    },
  ],
});

const CARGO_LOCK = "Cargo.lock";
const NESTED_CARGO = join("nested", CARGO_LOCK);
const CARGO_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
const crateV1 = { package: { name: "fixture-crate", version: "1.0.0", ecosystem: "crates.io" } };
const crateV2 = { package: { ...crateV1.package, version: "2.0.0" } };

function cargoLock(packages: { name: string; version: string; source?: string }[]): string {
  return [
    "version = 3",
    ...packages.flatMap(({ name, version, source = CARGO_REGISTRY }) => [
      "",
      "[[package]]",
      `name = "${name}"`,
      `version = "${version}"`,
      `source = "${source}"`,
      ...(source.startsWith("registry+") ? [`checksum = "${"a".repeat(64)}"`] : []),
    ]),
    "",
  ].join("\n");
}

function cargoSource(path: string, ...packages: object[]) {
  return { source: { path, type: "lockfile" }, packages };
}

function delegatedReport(results: object[], exitCode = 0) {
  return { ok: exitCode === 0, exitCode, stdout: JSON.stringify({ results }), stderr: "" };
}

async function workspace(files: string[], verify: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-delegate-"));
  try {
    for (const file of files) {
      const path = join(root, file);
      await mkdir(dirname(path), { recursive: true });
      const content =
        file === "go.mod"
          ? `module example.invalid/project\n\ngo 1.23.0\n\nrequire ${GO_DEPENDENCY} v1.0.0\n`
          : "";
      await writeFile(path, content);
    }
    await verify(root);
  } finally {
    rmTemp(root);
  }
}

it("rejects a required scan with an omitted source and retains the reported finding", () =>
  workspace(["go.mod", NESTED_CARGO], async (root) => {
    await writeFile(join(root, NESTED_CARGO), cargoLock([crateV1.package]));
    const result = await runOsvWithCoverage(
      root,
      scanner.args,
      async (args, cwd) => {
        assert.equal(cwd, root);
        assert(args.includes("--all-packages"));
        return {
          ok: false,
          exitCode: 1,
          stdout: JSON.stringify({ results: [source("go.mod", true)] }),
          stderr: "",
        };
      },
      false,
    );
    const { run, findings } = settleScanner(scanner, result);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.equal(findings?.length, 1);
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
  }));

it("requires Cargo packages in a clean report that lists every planned source", () =>
  workspace(["go.mod", NESTED_CARGO], async (root) => {
    const nested = join(root, NESTED_CARGO);
    await writeFile(nested, cargoLock([crateV1.package]));
    const required = { requiredScanners: [scanner.id] };
    const scan = async (...packages: object[]) => {
      const result = await runOsvWithCoverage(
        root,
        scanner.args,
        async () => delegatedReport([source("go.mod"), cargoSource(nested, ...packages)]),
        false,
      );
      return settleScanner(scanner, result).run;
    };

    const partial = await scan();
    assert.equal(partial.status, "partial");
    assert.equal(partial.reportGap, "partial");
    assert.equal(scanHealthGate([partial], required).ok, false);

    const complete = await scan(crateV1);
    assert.equal(complete.status, "ran");
    assert.equal(scanHealthGate([complete], required).ok, true);
  }));

it("requires each reported Cargo version in its own lockfile and retains the finding", () =>
  workspace([CARGO_LOCK, NESTED_CARGO], async (root) => {
    const nested = join(root, NESTED_CARGO);
    await writeFile(join(root, CARGO_LOCK), cargoLock([crateV2.package]));
    await writeFile(nested, cargoLock([crateV1.package, crateV2.package]));
    const required = { requiredScanners: [scanner.id] };
    const advisory = "CVE-2099-0004";
    const vulnerable = { ...crateV1, vulnerabilities: [{ id: advisory }] };
    const scan = async (...nestedPackages: object[]) => {
      const result = await runOsvWithCoverage(
        root,
        scanner.args,
        async () =>
          delegatedReport(
            [cargoSource(CARGO_LOCK, crateV2), cargoSource(nested, ...nestedPackages)],
            1,
          ),
        false,
      );
      return settleScanner(scanner, result);
    };

    const partial = await scan(vulnerable);
    assert.equal(partial.run.status, "partial");
    assert.equal(partial.run.reportGap, "partial");
    assert.match(partial.run.reason ?? "", /nested[/\\]Cargo\.lock/);
    assert.equal(scanHealthGate([partial.run], required).ok, false);
    assert.deepEqual(
      partial.findings?.map(({ name }) => name),
      [`fixture-crate@1.0.0: ${advisory}`],
    );

    const complete = await scan(vulnerable, crateV2);
    assert.equal(complete.run.status, "ran");
    assert.equal(scanHealthGate([complete.run], required).ok, true);
    assert.deepEqual(complete.findings, partial.findings);
  }));

it("rejects Cargo version proof when the exact lockfile bytes change during the scan", () =>
  workspace([CARGO_LOCK], async (root) => {
    const file = join(root, CARGO_LOCK);
    const lock = cargoLock([crateV1.package]);
    await writeFile(file, lock);
    const result = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => {
        await writeFile(file, lock.replace("version = 3", "version  =3"));
        return delegatedReport([cargoSource(CARGO_LOCK, crateV1)]);
      },
      false,
    );
    const { run } = settleScanner(scanner, result);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.match(run.reason ?? "", /Cargo\.lock/);
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
  }));

it("rejects Cargo dependencies from other sources that OSV reports as crates.io", () =>
  workspace([CARGO_LOCK], async (root) => {
    const file = join(root, CARGO_LOCK);
    const revision = "a".repeat(40);
    const alternate = { package: { ...crateV1.package, name: "fixture-other-crate" } };
    for (const source of [
      "registry+https://alternate.invalid/index",
      `git+https://alternate.invalid/fixture?rev=${revision}#${revision}`,
    ]) {
      await writeFile(file, cargoLock([crateV1.package, { ...alternate.package, source }]));
      const result = await runOsvWithCoverage(
        root,
        scanner.args,
        async () => delegatedReport([cargoSource(CARGO_LOCK, crateV1, alternate)]),
        false,
      );
      const { run } = settleScanner(scanner, result);
      assert.equal(run.status, "partial");
      assert.equal(run.reportGap, "unsupported");
      assert.match(run.reason ?? "", /Cargo\.lock/);
      assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, false);
    }
  }));

it("retains local Cargo advisories without certifying crates.io origin", () =>
  workspace([CARGO_LOCK], async (root) => {
    const local = { ...crateV1.package, name: "fixture-local" };
    const advisory = "CVE-2099-0004";
    const localFinding = { package: local, vulnerabilities: [{ id: advisory }] };
    const lock = cargoLock([crateV2.package]);
    await writeFile(
      join(root, CARGO_LOCK),
      lock + `\n[[package]]\nname = "${local.name}"\nversion = "${local.version}"\n`,
    );
    const process = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => delegatedReport([cargoSource(CARGO_LOCK, localFinding, crateV2)], 1),
      false,
    );
    const { run, findings } = settleScanner(scanner, process);
    assert.equal(run.status, "partial");
    assert.equal(run.reportGap, "partial");
    assert.match(run.reason ?? "", /advisory to a local Cargo package/);
    assert.deepEqual(
      findings?.map(({ name }) => name),
      [`${local.name}@${local.version}: ${advisory}`],
    );
  }));
