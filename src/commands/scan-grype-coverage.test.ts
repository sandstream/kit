import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import type { SourceEvidence } from "../reported-source-evidence.js";
import type { ScannerRun } from "../scanners.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { EMPTY_SARIF, makeFixture, scan, toml, tool } from "./scan.test-support.js";

const requirement =
  '[scan]\ndelegates = ["grype"]\n[governance.scan]\nrequired_scanners = ["grype"]\n';

it(
  "uses the physical Grype scope and refuses an empty package inventory",
  {
    skip: process.platform === "win32",
  },
  async () => {
    const f = makeFixture();
    try {
      toml(f, requirement);
      tool(
        f,
        "grype",
        `
      [ "$1" = "dir:$PWD" ] || exit 4
      for arg in "$@"; do
        case "$arg" in
          cyclonedx-json=*) printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"%s","type":"file"},"tools":{"components":[{"name":"grype"}]}}}' "$PWD" > "\${arg#*=}" ;;
        esac
      done
      printf '%s' '${EMPTY_SARIF}'
    `,
        false,
      );
      const result = await scan(f, ["--strict", "--json"]);
      const summary = JSON.parse(result.stdout) as { runs: ScannerRun[] };
      assert.equal(result.exitCode, 1);
      assert.deepEqual(
        summary.runs.map(({ id, status, noTarget }) => ({ id, status, noTarget })),
        [{ id: "grype", status: "not-applicable", noTarget: true }],
      );
    } finally {
      await rmTemp(f.dir);
    }
  },
);

it(
  "retains Grype findings when its inventory is missing",
  {
    skip: process.platform === "win32",
  },
  async () => {
    const f = makeFixture();
    try {
      toml(f, requirement);
      const sarif = JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "grype" } },
            results: [
              { ruleId: "example", level: "warning", message: { text: "Synthetic finding" } },
            ],
          },
        ],
      });
      tool(f, "grype", "printf '%s' '" + sarif + "'", false);
      const result = await scan(f, ["--strict", "--json"], { KIT_EXPLOIT_INTEL: "0" });
      const summary = JSON.parse(result.stdout) as { runs: ScannerRun[]; findings: unknown[] };
      assert.equal(result.exitCode, 1, result.stdout + result.stderr);
      assert.equal(summary.runs[0]?.status, "partial");
      assert.equal(summary.runs[0]?.reportGap, "missing");
      assert.equal(summary.findings.length, 1);
    } finally {
      await rmTemp(f.dir);
    }
  },
);

it(
  "exports the verified npm lockfile row for a Grype finding",
  { skip: process.platform === "win32" && "The Grype fixture requires a POSIX shell" },
  async () => {
    const f = makeFixture();
    try {
      toml(f, requirement);
      const file = "package-lock.json";
      const ruleId = "fixture-advisory-pkg";
      const lock = {
        name: "fixture",
        lockfileVersion: 3,
        packages: { "": { name: "fixture" }, "node_modules/pkg": { version: "1.0.0" } },
      };
      const source = JSON.stringify(lock, null, 2);
      const line = source.split("\n").findIndex((row) => row.includes('"node_modules/pkg"')) + 1;
      writeFileSync(join(f.dir, file), source);
      const result = {
        ruleId,
        level: "error",
        message: { text: `Package pkg, version 1.0.0 was found at: /${file}` },
        locations: [
          { physicalLocation: { artifactLocation: { uri: `/${file}` }, region: { startLine: 1 } } },
        ],
      };
      tool(f, "grype", lockfileReports(file, result), false);
      const env = { KIT_EXPLOIT_INTEL: "0" };
      const json = await scan(f, ["--strict", "--json"], env);
      assert.equal(json.exitCode, 1, json.stdout + json.stderr);
      const body = JSON.parse(json.stdout) as {
        runs: ScannerRun[];
        findings: { status: string; sourceEvidence?: SourceEvidence }[];
      };
      assert.equal(body.runs[0].status, "ran");
      assert.equal(body.findings.length, 1);
      assert.equal(body.findings[0].status, "fail");
      assert.deepEqual(body.findings[0].sourceEvidence, {
        status: "located",
        locations: [{ file, line, pattern: ruleId }],
      });
      const sarif = await scan(f, ["--strict", "--sarif"], env);
      assert.equal(sarif.exitCode, 1, sarif.stdout + sarif.stderr);
      const exported = JSON.parse(sarif.stdout).runs[0].results[0];
      assert.deepEqual(exported.locations[0].physicalLocation, {
        artifactLocation: { uri: file },
        region: { startLine: line },
      });
    } finally {
      await rmTemp(f.dir);
    }
  },
);

function lockfileReports(file: string, result: unknown): string {
  const inventory = {
    components: [
      {
        type: "library",
        name: "pkg",
        version: "1.0.0",
        "bom-ref": "fixture",
        purl: "pkg:npm/pkg@1.0.0",
        properties: [{ name: "syft:location:0:path", value: `/${file}` }],
      },
    ],
    vulnerabilities: [{ id: "fixture-advisory", affects: [{ ref: "fixture" }] }],
  };
  const sarif = JSON.stringify({
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "grype" } }, results: [result] }],
  });
  return `
    for arg in "$@"; do
      case "$arg" in
        cyclonedx-json=*) printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"%s","type":"file"},"tools":{"components":[{"name":"grype"}]}},%s' "$PWD" '${JSON.stringify(inventory).slice(1)}' > "\${arg#*=}" ;;
      esac
    done
    printf '%s' '${sarif}'
  `;
}
