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
