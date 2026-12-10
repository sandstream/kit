import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";

import { checkNpmAudit } from "./check-security.js";
import { checkOsvScanner } from "./osv-source-check.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

async function fixture(run: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-check-"));
  try {
    await mkdir(join(root, "nested"));
    await writeFile(join(root, "go.mod"), "");
    await writeFile(join(root, "nested", "Cargo.lock"), "");
    await run(root);
  } finally {
    rmTemp(root);
  }
}

const clean = { package: { name: "example", version: "1.0" } };

function source(path: string, packages: object[] = [clean]) {
  return { source: { type: "lockfile", path }, packages };
}

function report(results: object[], exitCode = 0): ExecResult {
  return { ok: exitCode === 0, exitCode, stdout: JSON.stringify({ results }), stderr: "" };
}

it("requires proof for both planned paths before reporting complete-empty", () =>
  fixture(async (root) => {
    const go = source(join(root, "go.mod"));
    const rust = source(join("nested", "Cargo.lock"));
    const resolve = async () => "osv-scanner";
    const partial = await checkOsvScanner(root, {
      resolve,
      exec: async (_cmd, args) => {
        assert(args.includes("--all-packages"));
        return report([go, source(join("other", "Cargo.lock"))]);
      },
    });
    assert.equal(partial.status, "warn");
    assert.equal(partial.evidenceStatus, "partial");
    assert.equal(partial.didNotRun, true);
    assert.ok(partial.detail.includes(join("nested", "Cargo.lock")));
    const complete = await checkOsvScanner(root, { resolve, exec: async () => report([go, rust]) });
    assert.equal(complete.status, "pass");
    assert.equal(complete.evidenceStatus, "complete-empty");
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

it("requests the v1 package inventory when v1 rejects the stable flag", () =>
  fixture(async (root) => {
    const flags: string[] = [];
    const result = await checkOsvScanner(root, {
      resolve: async () => "osv-scanner",
      exec: async (_cmd, args) => {
        const flag = args.at(-1) ?? "";
        flags.push(flag);
        return flag === "--all-packages"
          ? {
              ok: false,
              exitCode: 2,
              stdout: "",
              stderr: "flag provided but not defined: -all-packages",
            }
          : report([source("go.mod"), source(join("nested", "Cargo.lock"))]);
      },
    });
    assert.deepEqual(flags, ["--all-packages", "--experimental-all-packages"]);
    assert.equal(result.evidenceStatus, "complete-empty");
  }));

/**
 * kit-research `kit-compatibility-top-repos.md`, Re-run 2026-12-04: in 5 repos the row said only
 * "scanner failed with exit code 127", read as a missing binary. 127 is osv-scanner's own
 * general-error code: it exits 127 whenever it logged an error, even after printing its report.
 */
it("names osv-scanner's general error and its message, and keeps the printed report", () =>
  fixture(async (root) => {
    const logged = "failed to resolve a parent POM: connection refused";
    const reports = [source("go.mod"), source(join("nested", "Cargo.lock"))];
    const failed = (stdout: string): ExecResult => ({
      ok: false,
      exitCode: 127,
      stdout,
      stderr: `Scanning dir .\n${logged}\n`,
    });
    const resolve = async () => "osv-scanner";
    const printed = await checkOsvScanner(root, {
      resolve,
      exec: async () => failed(JSON.stringify({ results: reports })),
    });
    assert.equal(printed.status, "warn");
    assert.equal(printed.evidenceStatus, "partial");
    assert.match(
      printed.detail,
      /osv-scanner logged an error \(exit 127, its general-error code\)/,
    );
    assert.ok(printed.detail.includes(logged), printed.detail);
    const silent = await checkOsvScanner(root, { resolve, exec: async () => failed("") });
    assert.equal(silent.evidenceStatus, "unavailable");
    assert.ok(silent.detail.includes(logged), silent.detail);
  }));

/** osv-scanner absent: PATH holds only an empty directory, so neither mise nor which resolves. */
async function withoutOsvScanner(lockfile: string, run: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-absent-"));
  const emptyBin = await mkdtemp(join(tmpdir(), "kit-osv-path-"));
  const saved = { PATH: process.env.PATH, Path: process.env.Path };
  process.env.PATH = emptyBin;
  delete process.env.Path;
  try {
    await writeFile(join(root, "package.json"), '{"name":"fixture","version":"1.0.0"}');
    await writeFile(join(root, lockfile), "");
    await run(root);
  } finally {
    if (saved.PATH === undefined) delete process.env.PATH;
    else process.env.PATH = saved.PATH;
    if (saved.Path !== undefined) process.env.Path = saved.Path;
    rmTemp(root);
    rmTemp(emptyBin);
  }
}

for (const lockfile of ["pnpm-lock.yaml", "yarn.lock", "bun.lock"]) {
  it(`names the gap when osv-scanner is missing on a repo whose lockfile is ${lockfile}`, () =>
    withoutOsvScanner(lockfile, async (root) => {
      const osv = await checkOsvScanner(root);
      assert.equal(osv.status, "warn", osv.detail);
      assert.equal(osv.didNotRun, true);
      assert.equal(osv.evidenceStatus, "unavailable");
      assert.match(osv.detail, /osv-scanner is not installed/);
      assert.ok(osv.detail.includes(lockfile), osv.detail);
      const npm = await checkNpmAudit(root);
      assert.equal(npm.status, "skip");
      assert.doesNotMatch(npm.detail, /covered by/);
      assert.match(npm.detail, /see the osv-scanner \(deps\) row/);
    }));
}

it("does not count bun.lockb, which osv-scanner does not read", () =>
  withoutOsvScanner("bun.lockb", async (root) => {
    const osv = await checkOsvScanner(root);
    assert.equal(osv.status, "skip");
    assert.equal(osv.detail, "no applicable manifests for OSV");
  }));

for (const lockfile of ["packages.config", "packages.lock.json"]) {
  it(`names the gap when osv-scanner is missing on a NuGet repo with ${lockfile}`, () =>
    withoutOsvScanner(lockfile, async (root) => {
      const osv = await checkOsvScanner(root);
      assert.equal(osv.status, "warn", osv.detail);
      assert.equal(osv.didNotRun, true);
      assert.equal(osv.evidenceStatus, "unavailable");
      assert.match(osv.detail, /osv-scanner is not installed/);
      assert.ok(osv.detail.includes(lockfile), osv.detail);
    }));
}
