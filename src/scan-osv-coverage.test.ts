import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it } from "node:test";

import { runOsvSbomWithCoverage, runOsvWithCoverage } from "./scan-osv-coverage.js";
import { settleScanner } from "./scan-result.js";
import { SCANNERS, scanHealthGate } from "./scanners.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { writeFileExclusive } from "./utils/exclusive-file.js";

const scanner = SCANNERS.find(({ id }) => id === "osv-scanner")!;
const source = (path: string, findings = false) => ({
  source: { path, type: "lockfile" },
  packages: [
    {
      package: { name: "proof-package", version: "1.0.0", ecosystem: "Go" },
      ...(findings ? { vulnerabilities: [{ id: "test-advisory", summary: "Test finding" }] } : {}),
    },
  ],
});

async function workspace(files: string[], verify: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "kit-osv-delegate-"));
  try {
    for (const file of files) {
      const path = join(root, file);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, "");
    }
    await verify(root);
  } finally {
    rmTemp(root);
  }
}

it("rejects a required scan with an omitted source and retains the reported finding", () =>
  workspace(["go.mod", join("nested", "Cargo.lock")], async (root) => {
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

it("accepts a clean report after every planned source appears", () =>
  workspace(["go.mod", join("nested", "Cargo.lock")], async (root) => {
    const result = await runOsvWithCoverage(
      root,
      scanner.args,
      async () => ({
        ok: true,
        exitCode: 0,
        stdout: JSON.stringify({
          results: [source("go.mod"), source(join(root, "nested", "Cargo.lock"))],
        }),
        stderr: "",
      }),
      false,
    );
    const { run } = settleScanner(scanner, result);
    assert.equal(run.status, "ran");
    assert.equal(scanHealthGate([run], { requiredScanners: [scanner.id] }).ok, true);
  }));

it("requires a complete empty inventory to accept the OSV no-sources exit", () =>
  workspace([join(".terraform", "providers", "go.mod")], async (root) => {
    const run = async () => ({ ok: false, exitCode: 128, stdout: "", stderr: "" });
    const included = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(included.status, "partial");
    assert.equal(included.reportGap, "missing");
    const excluded = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, true),
    ).run;
    assert.equal(excluded.status, "not-applicable");
    assert.equal(excluded.noTarget, true);
  }));

it("compares the delegated report with npm lockfiles in each directory", () =>
  workspace(["package-lock.json", join("nested", "package-lock.json")], async (root) => {
    const plan = { requiredScanners: [scanner.id] };
    const reported = [source("package-lock.json")];
    const run = async () => ({
      ok: true,
      exitCode: 0,
      stdout: JSON.stringify({ results: reported }),
      stderr: "",
    });
    const partial = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(partial.status, "partial");
    assert.ok(partial.reason?.includes(join("nested", "package-lock.json")));
    assert.equal(scanHealthGate([partial], plan).ok, false);

    reported.push(source(join(root, "nested", "package-lock.json")));
    const complete = settleScanner(
      scanner,
      await runOsvWithCoverage(root, scanner.args, run, false),
    ).run;
    assert.equal(complete.status, "ran");
    assert.equal(scanHealthGate([complete], plan).ok, true);
  }));

it("rejects the wrong or unreported SBOM and retains reported findings", () =>
  workspace(["target/bom.json"], async (root) => {
    const sbom = { ...scanner, evidence: "osv-sbom" as const };
    const args = ["scan", "source", "-L", join("target", "bom.json")];
    const wrong = source(join(root, "target", "other-bom.json"), true);
    wrong.source.type = "sbom";
    const run = async () => ({
      ok: false,
      exitCode: 1,
      stdout: JSON.stringify({ results: [wrong] }),
      stderr: "",
    });
    const partial = settleScanner(sbom, await runOsvSbomWithCoverage(root, args, run));
    assert.equal(partial.run.status, "partial");
    assert.equal(partial.run.reportGap, "partial");
    assert.equal(partial.findings?.length, 1);
    const empty = settleScanner(
      sbom,
      await runOsvSbomWithCoverage(root, args, async () => ({
        ok: true,
        exitCode: 0,
        stdout: '{"results":[]}',
        stderr: "",
      })),
    );
    assert.equal(empty.run.status, "partial");
    assert.equal(empty.run.reportGap, "missing");
  }));

it("accepts an inherited SBOM path and detects mutation during the scan", () =>
  workspace(["target/bom.json", "child/settings"], async (root) => {
    const child = join(root, "child");
    const file = join(root, "target", "bom.json");
    const args = ["scan", "source", "-L", file];
    const matches = source(file);
    matches.source.type = "sbom";
    const run = async () => ({
      ok: true,
      exitCode: 0,
      stdout: JSON.stringify({ results: [matches] }),
      stderr: "",
    });
    const sbom = { ...scanner, evidence: "osv-sbom" as const };
    const covered = settleScanner(sbom, await runOsvSbomWithCoverage(child, args, run));
    assert.equal(covered.run.status, "ran");
    assert.deepEqual(covered.run.targetFiles, [join("..", "target", "bom.json")]);
    const changed = settleScanner(
      sbom,
      await runOsvSbomWithCoverage(child, args, async () => {
        await writeFile(file, "new bytes");
        return run();
      }),
    );
    assert.equal(changed.run.status, "partial");
    assert.match(changed.run.reason ?? "", /changed during the scan/);
  }));

it("accepts different path casing only when it identifies the same SBOM", () =>
  workspace(["target/bom.json"], async (root) => {
    const planned = join("target", "bom.json");
    const alternate = join("target", "BOM.JSON");
    let aliasesSameFile = false;
    try {
      await writeFileExclusive(join(root, alternate), "{}");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      aliasesSameFile = true;
    }
    const report = source(alternate);
    report.source.type = "sbom";
    const args = ["scan", "source", "-L", planned];
    const scanned = await runOsvSbomWithCoverage(root, args, async () => ({
      ok: true,
      exitCode: 0,
      stdout: JSON.stringify({ results: [report] }),
      stderr: "",
    }));
    assert.equal(scanned.evidence?.status, aliasesSameFile ? "complete" : "partial");
    assert.equal(await readFile(join(root, planned), "utf8"), "");
  }));
