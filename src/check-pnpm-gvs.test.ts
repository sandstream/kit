import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import {
  auditPnpmGvs,
  checkPnpmGvs,
  findPnpmLockTraversalKeys,
  vulnerablePnpmPackageManager,
} from "./check-pnpm-gvs.js";

describe("check-pnpm-gvs (GHSA-jg5c-8mvg-5wph)", () => {
  it("flags enable-global-virtual-store=true in .npmrc with vulnerable pnpm@12.<10", () => {
    const results = auditPnpmGvs({
      npmrc: "enable-global-virtual-store=true\n",
      packageJson: JSON.stringify({ packageManager: "pnpm@12.9.0" }),
    });
    assert.equal(results.length, 1);
    assert.equal(results[0].status, "fail");
    assert.equal(results[0].severity, "critical");
    assert.match(results[0].detail, /GHSA-jg5c-8mvg-5wph/);
  });

  it("flags enableGlobalVirtualStore: true in pnpm-workspace.yaml with pnpm@12.0.1", () => {
    const results = auditPnpmGvs({
      pnpmWorkspace: "packages:\n  - 'packages/*'\nenableGlobalVirtualStore: true\n",
      packageJson: JSON.stringify({ packageManager: "pnpm@12.0.1" }),
    });
    assert.equal(results.length, 1);
    assert.match(results[0].detail, /pnpm-workspace\.yaml/);
  });

  it("does not flag patched pnpm@12.10.0+ or non-v12 pnpm", () => {
    assert.equal(
      vulnerablePnpmPackageManager(JSON.stringify({ packageManager: "pnpm@12.10.0" })),
      null,
    );
    assert.equal(
      vulnerablePnpmPackageManager(JSON.stringify({ packageManager: "pnpm@12.11.2" })),
      null,
    );
    assert.equal(
      vulnerablePnpmPackageManager(JSON.stringify({ packageManager: "pnpm@10.28.0" })),
      null,
    );
    assert.deepEqual(
      auditPnpmGvs({
        npmrc: "enable-global-virtual-store=true\n",
        packageJson: JSON.stringify({ packageManager: "pnpm@12.10.0" }),
      }),
      [],
    );
  });

  it("detects traversal keys in pnpm-lock.yaml while ignoring normal versions and file:../ workspace refs", () => {
    const lock = [
      "lockfileVersion: '9.0'",
      "packages:",
      "  lodash@4.17.21:",
      "    resolution: {integrity: sha512-abc}",
      "  'local-pkg@file:../local-pkg':",
      "    resolution: {directory: ../local-pkg}",
      "  'evil@../../../../../../tmp/kit-probe':",
      "    resolution: {tarball: https://example.invalid/evil.tgz}",
    ].join("\n");
    const hits = findPnpmLockTraversalKeys(lock);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].key, "evil@../../../../../../tmp/kit-probe");
    assert.equal(hits[0].line, 7);

    const results = auditPnpmGvs({ pnpmLock: lock });
    assert.equal(results.length, 1);
    assert.equal(results[0].status, "fail");
    assert.equal(results[0].severity, "critical");
  });

  it("reads files from disk via checkPnpmGvs and returns [] on clean repos", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-pnpm-gvs-"));
    t.after(() => rmTemp(dir));
    assert.deepEqual(checkPnpmGvs(dir), []);
    writeFileSync(join(dir, ".npmrc"), "enable-global-virtual-store=true\n");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ packageManager: "pnpm@12.9.0" }));
    const results = checkPnpmGvs(dir);
    assert.equal(results.length, 1);
    assert.equal(results[0].status, "fail");
  });
});
