import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";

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
