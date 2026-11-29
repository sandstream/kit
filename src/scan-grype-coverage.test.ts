import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { it } from "node:test";
import { ingestStrict } from "./adapters/ingest.js";
import { toSarif } from "./sbom.js";
import { settleScanner } from "./scan-result.js";
import { readGrypeDirectoryCoverage, runGrypeSbom } from "./scan-grype-coverage.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("accepts only a Grype inventory bound to the physical directory and its package locations", async () => {
  const fixture = realpathSync(mkdtempSync(join(tmpdir(), "kit-grype-scope-fixture-")));
  try {
    const root = join(fixture, "target");
    mkdirSync(root);
    writeFileSync(join(root, "package-lock.json"), "{}");
    const scoped = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: {
        component: { type: "file", name: root },
        tools: { components: [{ name: "grype" }] },
      },
    };
    const entry = {
      type: "library",
      name: "pkg",
      version: "1.0.0",
      "bom-ref": "fixture",
      purl: "pkg:npm/pkg@1.0.0",
    };
    const component = (path: string) => ({
      ...entry,
      properties: [{ name: "syft:location:0:path", value: path }],
    });
    const read = (components: unknown[]) =>
      readGrypeDirectoryCoverage(JSON.stringify({ ...scoped, components }), root);
    assert.deepEqual(read([component("/package-lock.json")]), {
      status: "complete",
      packageCount: 1,
    });
    assert.equal(read([]).status, "not-applicable");
    assert.equal(read([entry]).status, "partial");
    assert.equal(read([component("/../package-lock.json")]).status, "partial");
    assert.equal(read([component(join(fixture, "outside.json"))]).status, "partial");
    assert.equal(readGrypeDirectoryCoverage(JSON.stringify(scoped), fixture).status, "partial");
    assert.equal(readGrypeDirectoryCoverage(null, root).status, "partial");
    const vulnerabilities = [
      { id: "CVE-2000-0001", affects: [{ ref: "fixture" }] },
      { id: "CVE-2000-0002", affects: [{ ref: "fixture" }] },
    ];
    const readReported = (components: unknown[]) =>
      readGrypeDirectoryCoverage(JSON.stringify({ ...scoped, components, vulnerabilities }), root);
    assert.deepEqual(readReported([component("/package-lock.json")]), {
      status: "complete",
      packageCount: 1,
      requiredFindings: [
        {
          name: "grype: CVE-2000-0001-pkg",
          version: "1.0.0",
          packageName: "pkg",
          sourceFiles: ["package-lock.json"],
        },
        {
          name: "grype: CVE-2000-0002-pkg",
          version: "1.0.0",
          packageName: "pkg",
          sourceFiles: ["package-lock.json"],
        },
      ],
    });
    assert.equal(readReported([]).status, "partial");
  } finally {
    await rmTemp(fixture);
  }
});

it("requires the declared inventory and a distinct SARIF finding for each version", () => {
  const scanner = {
    id: "grype",
    bin: "grype",
    args: [],
    format: "sarif",
    evidence: "grype-directory",
  } as const;
  const row = {
    ruleId: "example-pkg",
    message: {
      text: "A high vulnerability in npm package: pkg, version 1.0.0 was found at: /package-lock.json",
    },
  };
  const sarif = (results: unknown[]) =>
    JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "grype" } }, results }],
    });
  const settle = (rows: unknown[], evidence?: Parameters<typeof settleScanner>[1]["evidence"]) =>
    settleScanner({ ...scanner, args: [] }, { ok: true, stdout: sarif(rows), evidence });
  assert.equal(settle([row]).run.reportGap, "missing");
  const evidence = {
    status: "complete",
    packageCount: 2,
    requiredFindings: [
      { name: "grype: example-pkg", version: "1.0.0", packageName: "pkg", sourceFiles: [] },
      { name: "grype: example-pkg", version: "2.0.0", packageName: "pkg", sourceFiles: [] },
    ],
  } satisfies NonNullable<Parameters<typeof settleScanner>[1]["evidence"]>;
  const inventory = evidence;
  const partial = settle([row, row], inventory);
  assert.equal(partial.run.status, "partial");
  // Two identical rows are one finding seen twice; they cannot stand for two versions.
  assert.equal(partial.findings?.length, 1);
  assert.equal((partial.findings?.[0] as { occurrences?: number }).occurrences, 2);
  const second = { ...row, message: { text: row.message.text.replace("1.0.0", "2.0.0") } };
  const complete = settle([row, second], inventory);
  assert.equal(complete.run.status, "ran");
  assert.equal(complete.findings?.length, 2);
  for (const finding of complete.findings ?? []) {
    assert.equal(finding.hasFindings, true);
    assert.deepEqual(finding.sourceEvidence, {
      status: "missing",
      reported: [{ pattern: "example-pkg" }],
    });
  }
  const withoutRule = settle([row, { message: second.message }], inventory);
  assert.equal(withoutRule.run.status, "partial");
  assert.equal(withoutRule.findings?.length, 2);
  assert.equal(withoutRule.findings?.[1].scanIncomplete, true);
});

it("locates only an unambiguous npm lockfile package for a scoped Grype finding", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-grype-lockfile-fixture-")));
  try {
    const file = "package-lock.json";
    const inventory = JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: {
        component: { type: "file", name: root },
        tools: { components: [{ name: "grype" }] },
      },
      components: [
        {
          type: "library",
          name: "fixture-pkg",
          version: "1.0.0",
          "bom-ref": "pkg",
          purl: "pkg:npm/fixture-pkg@1.0.0",
          properties: [{ name: "syft:location:0:path", value: `/${file}` }],
        },
      ],
      vulnerabilities: [{ id: "fixture-advisory", affects: [{ ref: "pkg" }] }],
    });
    const read = (lock: unknown) => {
      writeFileSync(join(root, file), JSON.stringify(lock, null, 2));
      const result = readGrypeDirectoryCoverage(inventory, root);
      assert.ok(result.status === "complete");
      assert.equal(result.packageCount, 1);
      return result.requiredFindings?.[0];
    };
    const exact = { version: "1.0.0" };
    const fallback = {
      name: "grype: fixture-advisory-fixture-pkg",
      packageName: "fixture-pkg",
      version: "1.0.0",
      sourceFiles: [file],
    };
    const lock = { lockfileVersion: 3, packages: { "": {}, "node_modules/fixture-pkg": exact } };
    assert.deepEqual(read(lock), { ...fallback, sourcePositions: [{ file, line: 5 }] });
    assert.deepEqual(read({ ...lock, lockfileVersion: 1 }), fallback);
    assert.deepEqual(read({ ...lock, packages: { "node_modules/fixture-pkg": exact } }), fallback);
    for (const other of [
      { version: "2.0.0" },
      { ...exact, link: true },
      { ...exact, name: "other" },
    ]) {
      assert.deepEqual(
        read({ ...lock, packages: { "": {}, "node_modules/fixture-pkg": other } }),
        fallback,
      );
    }
    assert.deepEqual(
      read({
        ...lock,
        packages: { ...lock.packages, "node_modules/outer/node_modules/fixture-pkg": exact },
      }),
      fallback,
    );
  } finally {
    await rmTemp(root);
  }
});

it("keeps only inventory-bound Grype file labels and never exports a placeholder line", () => {
  const scanner = {
    id: "grype",
    bin: "grype",
    args: [],
    format: "sarif",
    evidence: "grype-directory",
  } as const;
  const ruleId = "fixture-pkg";
  const evidence = {
    status: "complete" as const,
    packageCount: 2,
    requiredFindings: [
      {
        name: "grype: " + ruleId,
        version: "1.0.0",
        packageName: "pkg",
        sourceFiles: ["app/lock.json"],
      },
    ],
  };
  const report = (uri: string) =>
    JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "grype", version: "0.114.0" } },
          results: [
            {
              ruleId,
              message: { text: `Package pkg, version 1.0.0 was found at: ${uri}` },
              locations: [
                { physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } },
              ],
            },
          ],
        },
      ],
    });
  const matched = settleScanner(
    { ...scanner, args: [] },
    { ok: true, stdout: report("/app/lock.json"), evidence },
  );
  const rejected = settleScanner(
    { ...scanner, args: [] },
    { ok: true, stdout: report("elsewhere/lock.json"), evidence },
  );
  assert.equal(matched.run.status, "ran");
  assert.deepEqual(matched.findings?.[0].sourceEvidence, {
    status: "missing",
    reported: [{ file: "app/lock.json", pattern: ruleId }],
  });
  assert.equal(rejected.run.status, "partial");
  assert.equal(rejected.findings?.[0].status, "fail");
  assert.doesNotMatch(rejected.findings?.[0].detail ?? "", /elsewhere/);
  assert.deepEqual(rejected.findings?.[0].sourceEvidence, {
    status: "missing",
    reported: [{ pattern: ruleId }],
  });
  const exported = JSON.stringify(toSarif(rejected.findings ?? [], false, [rejected.run]));
  assert.doesNotMatch(exported, /"physicalLocation"/);
  const replay = ingestStrict("sarif", exported);
  assert.ok(replay.ok);
  assert.equal(replay.coverage, "partial");
  const standalone = ingestStrict("sarif", report("/app/lock.json"));
  assert.ok(standalone.ok);
  assert.equal(standalone.findings[0].sourceEvidence?.status, "missing");
});

it("reassigns a rule-only witness and rejects repeated claims for a different package reference", () => {
  const scope = {
    status: "complete" as const,
    requiredFindings: ["app/pkg.json", "other/pkg.json"].map((file) => ({
      name: "grype: audit-pkg",
      packageName: "pkg",
      version: "1.0.0",
      sourceFiles: [file],
      sourcePositions: [{ file, line: 7 }],
    })),
  };
  const base = { ruleId: "audit-pkg", message: { text: "Package pkg, version 1.0.0 was found" } };
  const located = {
    ...base,
    locations: [
      {
        physicalLocation: { artifactLocation: { uri: "/app/pkg.json" }, region: { startLine: 1 } },
      },
    ],
  };
  const fixture = {
    id: "grype",
    bin: "grype",
    args: [],
    format: "sarif",
    evidence: "grype-directory",
  } as const;
  const settle = (...results: unknown[]) =>
    settleScanner(
      { ...fixture, args: [] },
      {
        ok: true,
        evidence: scope,
        stdout: JSON.stringify({
          runs: [{ tool: { driver: { name: "grype" } }, results }],
        }),
      },
    );
  assert.equal(settle(base, located).run.status, "ran");
  assert.equal(settle(located, base).run.status, "ran");
  assert.deepEqual(settle(base).findings?.[0].sourceEvidence, {
    status: "missing",
    reported: [{ pattern: "audit-pkg" }],
  });
  assert.deepEqual(settle(located).findings?.[0].sourceEvidence, {
    status: "located",
    locations: [{ file: "app/pkg.json", line: 7, pattern: "audit-pkg" }],
  });
  const repeated = { ...located, message: { text: base.message.text + " again" } };
  const incomplete = settle(located, repeated);
  assert.equal(incomplete.run.status, "partial");
  assert.match(incomplete.run.reason ?? "", /findings missing/);
  assert.equal(incomplete.findings?.length, 2);
  const wrongPackage = settle({
    ...located,
    message: { text: base.message.text.replace("pkg", "other") },
  });
  assert.equal(wrongPackage.run.status, "partial");
  assert.deepEqual(wrongPackage.findings?.[0].sourceEvidence, {
    status: "missing",
    reported: [{ pattern: "audit-pkg" }],
  });
});

it("binds Grype Maven coverage to the planned SBOM and checks findings in both reports", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-grype-sbom-test-"));
  const scanner = {
    id: "grype-sbom:.",
    bin: "grype",
    args: ["sbom:bom.json"],
    format: "sarif",
    evidence: "grype-sbom",
  } as const;
  try {
    const bom = join(root, "bom.json");
    writeFileSync(bom, "{}");
    const nativeMatch = {
      vulnerability: { id: "test-advisory" },
      artifact: { name: "test-package", version: "1.0.0" },
    };
    const finding = {
      ruleId: "test-advisory-test-package",
      level: "warning",
      message: { text: "Package test-package, version 1.0.0 was found" },
      locations: [
        { physicalLocation: { artifactLocation: { uri: "" }, region: { startLine: 1 } } },
      ],
    };
    async function scan(
      target: string | undefined,
      matches: object[],
      results: object[],
      mutate = false,
    ) {
      let sidecar = "";
      const process = await runGrypeSbom(root, [...scanner.args], async (argv) => {
        sidecar = argv.at(-1)?.slice(5) ?? "";
        assert.ok(sidecar);
        if (target)
          writeFileSync(
            sidecar,
            JSON.stringify({ source: { type: "sbom-file", target }, matches }),
          );
        if (mutate) writeFileSync(bom, "replacement bytes");
        return {
          ok: true,
          stdout: JSON.stringify({
            version: "2.1.0",
            runs: [{ tool: { driver: { name: "grype" } }, results }],
          }),
        };
      });
      assert.equal(existsSync(sidecar), false);
      return settleScanner({ ...scanner, args: [...scanner.args] }, process);
    }
    assert.equal((await scan(undefined, [], [])).run.reportGap, "missing");
    const wrong = await scan("elsewhere.json", [nativeMatch], [finding]);
    assert.equal(wrong.run.status, "partial");
    assert.equal(wrong.findings?.length, 1);
    const omitted = await scan("bom.json", [nativeMatch], []);
    assert.equal(omitted.run.status, "partial");
    assert.match(omitted.run.reason ?? "", /findings missing/);
    const covered = await scan(bom, [nativeMatch], [finding]);
    assert.equal(covered.run.status, "ran");
    assert.deepEqual(covered.run.targetFiles, ["bom.json"]);
    assert.equal(covered.findings?.length, 1);
    assert.deepEqual(covered.findings?.[0].sourceEvidence, {
      status: "missing",
      reported: [{ pattern: "test-advisory-test-package" }],
    });
    const changed = await scan(bom, [nativeMatch], [finding], true);
    assert.equal(changed.run.status, "partial");
    assert.match(changed.run.reason ?? "", /changed during/);
  } finally {
    rmTemp(root);
  }
});

it(
  "refuses Grype coverage for a reported SBOM alias that resolves to a different file",
  { skip: process.platform === "win32" && "This fixture requires POSIX symlink resolution" },
  async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-grype-sbom-alias-"));
    try {
      mkdirSync(join(root, "target"));
      const nested = join(root, "other", "nested");
      mkdirSync(nested, { recursive: true });
      const actual = join(root, "other", "bom.json");
      const bytes = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}';
      const planned = join("target", "bom.json");
      writeFileSync(join(root, planned), bytes);
      writeFileSync(actual, bytes);
      symlinkSync(nested, join(root, "target", "jump"), "dir");
      const target = ["target", "jump", "..", "bom.json"].join(sep);
      assert.equal(realpathSync.native(root + sep + target), realpathSync.native(actual));

      const scanner = {
        id: "grype-sbom:.",
        bin: "grype",
        args: [`sbom:${planned}`],
        format: "sarif",
        evidence: "grype-sbom",
      } as const;
      const process = await runGrypeSbom(root, [...scanner.args], async (args) => {
        const sidecar = args.find((arg) => arg.startsWith("json="));
        assert.ok(sidecar);
        writeFileSync(
          sidecar.slice(5),
          JSON.stringify({ source: { type: "sbom-file", target }, matches: [] }),
        );
        return {
          ok: true,
          stdout: JSON.stringify({
            version: "2.1.0",
            runs: [{ tool: { driver: { name: "grype" } }, results: [] }],
          }),
        };
      });
      const { run, findings } = settleScanner({ ...scanner, args: [...scanner.args] }, process);
      assert.equal(run.status, "partial");
      assert.equal(run.reportGap, "partial");
      assert.deepEqual(findings, []);
    } finally {
      rmTemp(root);
    }
  },
);
