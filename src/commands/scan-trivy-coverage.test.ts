import assert from "node:assert/strict";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { rmTemp } from "../temp-cleanup.test-support.js";
import type { ScannerRun } from "../scanners.js";
import { makeFixture, scan, toml, tool } from "./scan.test-support.js";

const emptySarif = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":[]}]}';

it(
  "refuses required Trivy coverage when the native run found nothing to scan",
  {
    skip: process.platform === "win32",
  },
  async () => {
    const f = makeFixture();
    try {
      const emptyNative = JSON.stringify({
        SchemaVersion: 2,
        ArtifactName: realpathSync(f.dir),
        ArtifactType: "filesystem",
        Trivy: { Version: "0.76.1" },
      }).replaceAll("'", "'\\''");
      toml(f, '[scan]\ndelegates=["trivy"]\n[governance.scan]\nrequired_scanners=["trivy"]\n');
      tool(
        f,
        "trivy",
        `
case "$*" in
  fs*"--format json"*) printf '%s' '${emptyNative}' ;;
  *) printf '%s' '${emptySarif}' ;;
esac`,
      );
      const result = await scan(f, ["--strict", "--json"]);
      const report = JSON.parse(result.stdout) as { runs: ScannerRun[] };
      assert.equal(result.exitCode, 1, result.stdout + result.stderr);
      assert.equal(report.runs[0]?.status, "not-applicable");
    } finally {
      await rmTemp(f.dir);
    }
  },
);

it(
  "retains a local Trivy finding and reports omitted Terraform in air-gap mode",
  { skip: process.platform === "win32" ? "Trivy fixture uses a POSIX shell" : false },
  async () => {
    const f = makeFixture();
    try {
      const target = realpathSync(f.dir);
      const file = "Dockerfile";
      const ruleId = "KIT-TRIVY-DOCKER";
      writeFileSync(join(f.dir, file), "FROM scratch\nUSER root\n");
      writeFileSync(join(f.dir, "main.tf"), "locals { fixture = true }\n");
      toml(
        f,
        '[air_gap]\nenabled = true\n[scan]\ndelegates = ["trivy-config"]\n[governance.scan]\nrequired_scanners = ["trivy-config"]\n',
      );
      const native = JSON.stringify({
        SchemaVersion: 2,
        ArtifactName: target,
        ArtifactType: "filesystem",
        Results: [
          {
            Target: file,
            Class: "config",
            Type: "dockerfile",
            MisconfSummary: { Successes: 1, Failures: 1 },
            Misconfigurations: [
              { ID: ruleId, Severity: "HIGH", Status: "FAIL", CauseMetadata: { StartLine: 2 } },
            ],
          },
        ],
      }).replaceAll("'", "'\\''");
      const physicalLocation = { artifactLocation: { uri: file }, region: { startLine: 2 } };
      const converted = {
        ruleId,
        level: "error",
        message: { text: "Fixture finding" },
        locations: [{ physicalLocation }],
      };
      const sarif = JSON.stringify({
        version: "2.1.0",
        runs: [{ tool: { driver: { name: "Trivy" } }, results: [converted] }],
      });
      tool(
        f,
        "trivy",
        String.raw`
case "$1" in
  config) printf '%s\n' "$@" > trivy-args.txt; printf '%s' '${native}' ;;
  convert) printf '%s' '${sarif}' ;;
  *) exit 1 ;;
esac`,
      );

      const result = await scan(f, ["--strict", "--json"], { KIT_EXPLOIT_INTEL: "0" });
      assert.equal(result.exitCode, 1, result.stdout + result.stderr);
      const report = JSON.parse(result.stdout) as {
        runs: ScannerRun[];
        findings: { name: string }[];
        coverage: string;
        scannerGate: { ok: boolean };
      };
      const args = readFileSync(join(f.dir, "trivy-args.txt"), "utf8").split("\n");
      const selection = args.find((arg) => arg.startsWith("--misconfig-scanners="));
      assert.ok(selection);
      const analyzers = selection.slice("--misconfig-scanners=".length).split(",");
      assert.ok(analyzers.includes("dockerfile"));
      assert.ok(!analyzers.includes("terraform"));
      assert.ok(args.includes("--raw-config-scanners="));
      assert.ok(args.includes("--skip-check-update"));
      assert.equal(report.runs[0]?.status, "partial");
      assert.match(report.runs[0]?.reason ?? "", /coverage for all expected configuration targets/);
      assert.equal(report.coverage, "partial");
      assert.equal(report.scannerGate.ok, false);
      assert.deepEqual(
        report.findings.map(({ name }) => name),
        ["Trivy: " + ruleId],
      );
    } finally {
      await rmTemp(f.dir);
    }
  },
);
