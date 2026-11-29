import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";

import { checkOsvScanner, runOsvSourceScan } from "./osv-source-check.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const CARGO_LOCK = join("nested", "Cargo.lock");
const CARGO_NAME = "fixture-crate";
const CARGO_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
const GO_DEPENDENCY = "example.invalid/fixture-module";
const crateV1 = { package: { name: CARGO_NAME, version: "1.0.0", ecosystem: "crates.io" } };
const crateV2 = { package: { ...crateV1.package, version: "2.0.0" } };

function cargoLock(versions: string[], registry = true): string {
  return [
    "version = 3",
    ...versions.flatMap((version) => [
      "",
      "[[package]]",
      `name = "${CARGO_NAME}"`,
      `version = "${version}"`,
      ...(registry ? [`source = "${CARGO_REGISTRY}"`, `checksum = "${"a".repeat(64)}"`] : []),
    ]),
    "",
  ].join("\n");
}

async function fixture(run: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-check-"));
  try {
    await mkdir(join(root, "nested"));
    await writeFile(
      join(root, "go.mod"),
      `module example.invalid/project\n\ngo 1.23.0\n\nrequire ${GO_DEPENDENCY} v1.0.0\n`,
    );
    await writeFile(join(root, CARGO_LOCK), cargoLock(["1.0.0", "2.0.0"]));
    await run(root);
  } finally {
    rmTemp(root);
  }
}

const clean = { package: { name: GO_DEPENDENCY, version: "1.0.0", ecosystem: "Go" } };

function source(path: string, packages: object[] = [clean]) {
  return { source: { type: "lockfile", path }, packages };
}

function report(results: object[], exitCode = 0): ExecResult {
  return { ok: exitCode === 0, exitCode, stdout: JSON.stringify({ results }), stderr: "" };
}

it("requires proof for both planned paths before reporting complete-empty", () =>
  fixture(async (root) => {
    const go = source(join(root, "go.mod"));
    const check = (rust: object) =>
      checkOsvScanner(root, {
        resolve: async () => "osv-scanner",
        exec: async (_cmd, args) => {
          assert(args.includes("--all-packages"));
          return report([go, rust]);
        },
      });

    for (const rust of [source(join("other", "Cargo.lock")), source(CARGO_LOCK, [])]) {
      const partial = await check(rust);
      assert.equal(partial.status, "warn");
      assert.equal(partial.evidenceStatus, "partial");
      assert.equal(partial.didNotRun, true);
      assert.match(partial.detail, /nested[/\\]Cargo\.lock/);
    }

    const complete = await check(source(CARGO_LOCK, [crateV1, crateV2]));
    assert.equal(complete.status, "pass");
    assert.equal(complete.evidenceStatus, "complete-empty");
  }));

it("keeps a Cargo finding when the report omits another version from its lockfile", () =>
  fixture(async (root) => {
    const vulnerable = {
      ...crateV1,
      vulnerabilities: [{ id: "CVE-2099-0004" }],
      groups: [{ max_severity: "9.8" }],
    };
    const check = (packages: object[]) =>
      checkOsvScanner(root, {
        resolve: async () => "osv-scanner",
        exec: async () => report([source("go.mod"), source(CARGO_LOCK, packages)], 1),
      });

    const partial = await check([vulnerable]);
    assert.equal(partial.status, "warn");
    assert.equal(partial.evidenceStatus, "partial");
    assert.equal(partial.scanIncomplete, true);
    assert.equal(partial.hasFindings, true);
    assert.equal(partial.severity, "critical");
    assert.match(partial.detail, /nested[/\\]Cargo\.lock/);
    assert.deepEqual(
      partial.findingSources?.map(({ package: pkg }) => pkg),
      [crateV1.package],
    );

    const complete = await check([vulnerable, crateV2]);
    assert.equal(complete.evidenceStatus, "complete");
    assert.equal(complete.scanIncomplete, undefined);
    assert.equal(complete.severity, "critical");
  }));

it("accepts only the exact optional local Cargo package in an otherwise empty inventory", () =>
  fixture(async (root) => {
    await writeFile(join(root, CARGO_LOCK), cargoLock(["1.0.0"], false));
    const check = (packages: object[], exitCode = 0) =>
      checkOsvScanner(root, {
        resolve: async () => "osv-scanner",
        exec: async () => report([source("go.mod"), source(CARGO_LOCK, packages)], exitCode),
      });

    for (const packages of [[], [crateV1]]) {
      const result = await check(packages);
      assert.equal(result.status, "pass");
      assert.equal(result.evidenceStatus, "complete-empty");
    }

    const wrongVersion = await check([crateV2]);
    assert.equal(wrongVersion.status, "warn");
    assert.equal(wrongVersion.scanIncomplete, true);
    assert.equal(wrongVersion.evidenceStatus, "partial");

    const localFinding = { ...crateV1, vulnerabilities: [{ id: "CVE-2099-0004" }] };
    const incomplete = await check([localFinding], 1);
    assert.equal(incomplete.evidenceStatus, "partial");
    assert.equal(incomplete.hasFindings, true);
    assert.match(incomplete.detail, /advisory to a local Cargo package/);
    assert.deepEqual(
      incomplete.findingSources?.map(({ package: pkg }) => pkg),
      [crateV1.package],
    );
  }));

it("keeps a critical finding when another dependency file is omitted", () =>
  fixture(async (root) => {
    const vulnerable = {
      ...clean,
      vulnerabilities: [{ id: "test-advisory" }],
      groups: [{ max_severity: "9.8" }],
    };
    const result = await checkOsvScanner(root, {
      resolve: async () => "osv-scanner",
      exec: async () => report([source("go.mod", [vulnerable])], 1),
    });
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "critical");
    assert.equal(result.evidenceStatus, "partial");
    assert.equal(result.hasFindings, true);
  }));

it("keeps an empty report unverified when dependency files are present", () =>
  fixture(async (root) => {
    const result = await checkOsvScanner(root, {
      resolve: async () => "osv-scanner",
      exec: async () => report([]),
    });
    assert.equal(result.status, "warn");
    assert.equal(result.evidenceStatus, "missing");
    assert.equal(result.didNotRun, true);
  }));

it("uses both legacy OSV flags when v1 rejects an offline scan flag", () =>
  fixture(async (root) => {
    const cases = [
      { offline: false, rejected: "all-packages" },
      { offline: true, rejected: "all-packages" },
      { offline: true, rejected: "offline" },
    ];
    for (const { offline, rejected } of cases) {
      const attempts: string[][] = [];
      const result = await checkOsvScanner(
        root,
        {
          resolve: async () => "osv-scanner",
          exec: async (_cmd, args) => {
            attempts.push(args);
            return attempts.length === 1
              ? {
                  ok: false,
                  exitCode: 2,
                  stdout: "",
                  stderr: `flag provided but not defined: -${rejected}`,
                }
              : report([source("go.mod"), source(CARGO_LOCK, [crateV1, crateV2])]);
          },
        },
        offline,
      );
      const base = ["--format", "json", "-r", "."];
      assert.deepEqual(attempts, [
        [...(offline ? ["--offline"] : []), "--all-packages", ...base],
        [...(offline ? ["--experimental-offline"] : []), "--experimental-all-packages", ...base],
      ]);
      assert.equal(result.evidenceStatus, "complete-empty");
    }
  }));

it("uses the flat source command for offline delegated SBOM scans", async () => {
  const args = ["--format", "json", "-L", "target/bom.json"];
  const attempts: string[][] = [];
  await runOsvSourceScan(["scan", "source", ...args, "--offline"], async (invocation) => {
    attempts.push(invocation);
    return attempts.length === 1
      ? { ok: false, exitCode: 2, stdout: "", stderr: "flag provided but not defined: -offline" }
      : report([]);
  });
  assert.deepEqual(attempts, [
    ["--offline", "--all-packages", ...args],
    ["--experimental-offline", "--experimental-all-packages", ...args],
  ]);
});

it("keeps an unavailable offline database from producing a clean verdict", () =>
  fixture(async (root) => {
    let attempts = 0;
    const result = await checkOsvScanner(
      root,
      {
        resolve: async () => "osv-scanner",
        exec: async (_cmd, args) => {
          attempts++;
          assert(args.includes("--offline"));
          return { ...report([], 127), stderr: "no offline database available" };
        },
      },
      true,
    );
    assert.equal(attempts, 1);
    assert.equal(result.status, "warn");
    assert.equal(result.evidenceStatus, "unavailable");
    assert.equal(result.didNotRun, true);
  }));
