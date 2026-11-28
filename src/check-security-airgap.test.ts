import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
import type { JsonCheck } from "./cli-checks-shared.js";
import { runCli } from "./cli-run.test-support.js";
import { makeFixture, toml, tool, type Fixture } from "./commands/scan.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function securityFixture(t: TestContext, offline = true) {
  const fixture = makeFixture();
  t.after(() => rmTemp(fixture.dir));
  const privateHome = join(fixture.dir, "home");
  mkdirSync(privateHome);
  toml(fixture, `version = 1\n[air_gap]\nenabled = ${offline}\n[memory]\ntrack_findings = false\n`);
  const fetchWitness = join(fixture.dir, "attempted-fetch");
  const toolWitness = join(fixture.dir, "started-tool");
  const intercept = join(fixture.dir, "intercept-fetch.mjs");
  writeFileSync(
    intercept,
    [
      'import { appendFileSync } from "node:fs";',
      "globalThis.fetch = async () => {",
      '  appendFileSync(process.env.KIT_TEST_FETCH_WITNESS, "attempt\\n");',
      "  return new Response(null, { status: 404 });",
      "};",
    ].join("\n"),
  );
  return { ...fixture, privateHome, fetchWitness, toolWitness, intercept };
}

async function runSecurity(
  fixture: ReturnType<typeof securityFixture>,
  env: Record<string, string> = {},
): Promise<JsonCheck[]> {
  const run = await runCli(
    ["check", "--category", "security", "--json", "--no-auto-install"],
    fixture.dir,
    {
      HOME: fixture.privateHome,
      USERPROFILE: fixture.privateHome,
      PATH: fixture.bin,
      NODE_OPTIONS: "--import=" + pathToFileURL(fixture.intercept).href,
      KIT_TEST_FETCH_WITNESS: fixture.fetchWitness,
      KIT_TEST_TOOL_WITNESS: fixture.toolWitness,
      KIT_ADVISORIES: "0",
      KIT_AIRGAP: "0",
      KIT_AUDIT_ANCHOR: "0",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_READ_ONLY: "1",
      KIT_BUMBLEBEE: "0",
      KIT_BUMBLEBEE_REQUIRED: "0",
      KIT_BUMBLEBEE_BIN: "",
      KIT_BUMBLEBEE_PROFILE: "baseline",
      KIT_BUMBLEBEE_ROOTS: "",
      KIT_BUMBLEBEE_CACHE: join(fixture.dir, "bumblebee-cache"),
      KIT_NO_DOWNLOAD: "0",
      KIT_SEMGREP_CONFIG: "",
      SEMGREP_ENABLE_VERSION_CHECK: "1",
      ...env,
    },
  );
  assert.ok(run.stdout.startsWith("{"), "Expected check JSON: " + run.stderr);
  return (JSON.parse(run.stdout) as { checks: JsonCheck[] }).checks;
}

function checkByName(checks: JsonCheck[], name: string): JsonCheck {
  const row = checks.find((check) => check.name === name);
  assert.ok(row, "Missing check " + name);
  return row;
}

const posix = { skip: process.platform === "win32" ? "scanner fixtures use POSIX shell" : false };

it(
  "refuses registry-backed dependency scanners before tool resolution under project air gap",
  posix,
  async (t) => {
    const fixture = securityFixture(t);
    writeFileSync(join(fixture.dir, "requirements.txt"), "fixture-package==1.2.3\n");
    writeFileSync(
      join(fixture.dir, "package.json"),
      '{"dependencies":{"fixture-package":"1.2.3"}}',
    );
    tool(
      fixture,
      "mise",
      'case "$1:$2" in which:pip-audit|which:guarddog) printf "%s\\n" "$2" >> "$KIT_TEST_TOOL_WITNESS";; esac\nexit 1',
    );
    for (const bin of ["guarddog", "pip-audit"]) {
      tool(fixture, bin, 'printf "%s\\n" scan >> "$KIT_TEST_TOOL_WITNESS"\nexit 1');
    }

    const checks = await runSecurity(fixture, { KIT_GUARDDOG: "1" });
    for (const name of ["guarddog (malware)", "pip-audit"]) {
      const row = checkByName(checks, name);
      assert.equal(row.status, "warn");
      assert.equal(row.evidenceStatus, "unavailable");
      assert.equal(row.didNotRun, true);
      assert.match(row.detail, /air-gap mode/);
    }
    assert.equal(existsSync(fixture.toolWitness), false);
    assert.equal(existsSync(fixture.fetchWitness), false);
  },
);

const refusedConfigs = [
  { kind: "registry rules", config: "p/default" },
  { kind: "remote rules", config: "https://example.invalid/rules?value=fixture-config-value" },
];
for (const { kind, config } of refusedConfigs) {
  it(`refuses Semgrep ${kind} before tool resolution under project air gap`, posix, async (t) => {
    const fixture = securityFixture(t);
    tool(
      fixture,
      "mise",
      'if [ "$1" = which ] && [ "$2" = semgrep ]; then printf "%s\\n" resolve >> "$KIT_TEST_TOOL_WITNESS"; fi\nexit 1',
    );
    tool(fixture, "semgrep", 'printf "%s\\n" scan >> "$KIT_TEST_TOOL_WITNESS"\nexit 1');
    const checks = await runSecurity(fixture, { KIT_SEMGREP_CONFIG: config });
    const row = checkByName(checks, "semgrep SAST");
    assert.equal(row.status, "skip");
    assert.match(row.detail, /air-gap: Semgrep rules require a network request/);
    assert.ok(!JSON.stringify(checks).includes(config));
    assert.ok(!JSON.stringify(checks).includes("fixture-config-value"));
    assert.equal(existsSync(fixture.toolWitness), false);
    assert.equal(existsSync(fixture.fetchWitness), false);
  });
}

it("reports an unavailable required Bumblebee scan without downloading under project air gap", async (t) => {
  const fixture = securityFixture(t);
  const checks = await runSecurity(fixture, { KIT_BUMBLEBEE: "1", KIT_BUMBLEBEE_REQUIRED: "1" });
  const row = checkByName(checks, "bumblebee (supply-chain)");
  assert.equal(row.status, "fail");
  assert.equal(row.didNotRun, true);
  assert.equal(row.evidenceStatus, "unavailable");
  assert.match(row.detail, /scanner not cached and downloads are disabled/);
  assert.equal(existsSync(fixture.fetchWitness), false);
});

function shellJson(value: object): string {
  return "'" + JSON.stringify(value).replaceAll("'", "'\\''") + "'";
}

for (const [reportedLine, expectedLine] of [
  [2, undefined],
  [7, 7],
] as const) {
  it(
    "confirms Trivy npm line " + reportedLine + " against the actual lockfile",
    posix,
    async (t) => {
      const fixture = securityFixture(t);
      const file = "package-lock.json";
      const advisory = "FIXTURE-ADVISORY";
      writeFileSync(join(fixture.dir, "Dockerfile"), "FROM scratch\n");
      writeFileSync(
        join(fixture.dir, file),
        [
          "{",
          '  "name": "fixture-root",',
          '  "version": "1.0.0",',
          '  "lockfileVersion": 3,',
          '  "packages": {',
          '    "": {"name":"fixture-root","version":"1.0.0"},',
          '    "node_modules/fixture-package": {"version":"1.2.3"}',
          "  }",
          "}",
        ].join("\n"),
      );
      const report = {
        SchemaVersion: 2,
        ArtifactType: "filesystem",
        ArtifactName: realpathSync(fixture.dir),
        Results: [
          {
            Target: file,
            Class: "lang-pkgs",
            Type: "npm",
            Packages: [
              {
                ID: "fixture-package@1.2.3",
                Name: "fixture-package",
                Version: "1.2.3",
                Locations: [{ StartLine: reportedLine }],
              },
            ],
            Vulnerabilities: [
              {
                VulnerabilityID: advisory,
                Severity: "HIGH",
                PkgID: "fixture-package@1.2.3",
                PkgName: "fixture-package",
                InstalledVersion: "1.2.3",
              },
            ],
          },
        ],
      };
      tool(fixture, "trivy", '[ "$1" = fs ] || exit 1\nprintf "%s\\n" ' + shellJson(report));
      const row = checkByName(await runSecurity(fixture), "trivy container scan");
      assert.equal(row.status, "fail");
      assert.equal(row.evidenceStatus, "complete");
      assert.deepEqual(row.findingSources, [
        {
          severity: "high",
          package: { ecosystem: "npm", name: "fixture-package", version: "1.2.3" },
          evidence: expectedLine
            ? { status: "located", locations: [{ file, pattern: advisory, line: expectedLine }] }
            : { status: "missing", reported: [{ file, pattern: advisory }] },
        },
      ]);
      assert.equal(existsSync(fixture.fetchWitness), false);
    },
  );
}

it(
  "runs local Trivy without network-backed updates and preserves incomplete Terraform coverage",
  posix,
  async (t) => {
    const fixture = securityFixture(t);
    for (const [file, content] of [
      ["Dockerfile", "FROM scratch\n"],
      ["main.tf", "locals { fixture = true }\n"],
      ["build.gradle", ""],
      ["gradle.lockfile", "org.example:fixture:1.0=default\n"],
    ]) {
      writeFileSync(join(fixture.dir, file!), content!);
    }
    const envelope = {
      SchemaVersion: 2,
      ArtifactType: "filesystem",
      ArtifactName: realpathSync(fixture.dir),
    };
    const fs = {
      ...envelope,
      Results: [{ Target: "gradle.lockfile", Class: "lang-pkgs", Type: "gradle" }],
    };
    const config = {
      ...envelope,
      Results: [
        {
          Target: "Dockerfile",
          Class: "config",
          Type: "dockerfile",
          Misconfigurations: [{ ID: "fixture-finding", Severity: "HIGH", Status: "FAIL" }],
        },
      ],
    };
    tool(
      fixture,
      "trivy",
      [
        'printf "%s\\n" "$*" >> "$KIT_TEST_TOOL_WITNESS"',
        'if [ "$1" = config ]; then',
        '  printf "%s\\n" ' + shellJson(config),
        "else",
        '  printf "%s\\n" ' + shellJson(fs),
        "fi",
      ].join("\n"),
    );
    const checks = await runSecurity(fixture);
    const invocations = readFileSync(fixture.toolWitness, "utf8").trim().split("\n");
    const filesystem = invocations.filter((line) => line.startsWith("fs "));
    assert.equal(filesystem.length, 2);
    for (const line of filesystem) {
      assert.match(line, /--offline-scan/);
      assert.match(line, /--skip-db-update/);
      assert.match(line, /--skip-java-db-update/);
      assert.match(line, /--skip-version-check/);
      assert.match(line, /--disable-telemetry/);
    }
    const iac = invocations.find((line) => line.startsWith("config "));
    assert.ok(iac);
    assert.match(iac, /--skip-check-update/);
    assert.match(iac, /--disable-telemetry/);
    const scanners = /--misconfig-scanners=([^ ]+)/.exec(iac)?.[1]?.split(",");
    assert.ok(scanners);
    assert.ok(scanners.includes("dockerfile"));
    assert.ok(!scanners.includes("terraform"));
    assert.equal(checkByName(checks, "trivy container scan").evidenceStatus, "complete-empty");
    assert.equal(checkByName(checks, "trivy fs (gradle)").evidenceStatus, "complete-empty");
    const row = checkByName(checks, "trivy config (IaC)");
    assert.equal(row.evidenceStatus, "partial");
    assert.equal(row.hasFindings, true);
    assert.equal(existsSync(fixture.fetchWitness), false);
  },
);

function localSemgrep(fixture: Fixture, versionCheck: "0" | "1"): void {
  writeFileSync(join(fixture.dir, "rules.yml"), "rules: []\n");
  writeFileSync(join(fixture.dir, "sample.js"), "const ordinary = 42;\n");
  const native = {
    results: [
      {
        check_id: "fixture-rule",
        path: "sample.js",
        start: { line: 1 },
        extra: { severity: "ERROR" },
      },
    ],
    errors: [],
    paths: { scanned: ["sample.js"] },
  };
  const sarif = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Semgrep OSS" } },
        results: [
          {
            ruleId: "fixture-rule",
            level: "error",
            message: { text: "Fixture finding" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "sample.js" },
                  region: { startLine: 1 },
                },
              },
            ],
          },
        ],
      },
    ],
  };
  tool(
    fixture,
    "semgrep",
    [
      `[ "$SEMGREP_ENABLE_VERSION_CHECK" = ${versionCheck} ] || exit 23`,
      'while [ "$#" -gt 0 ]; do',
      '  if [ "$1" = "--sarif-output" ]; then',
      "    shift",
      '    printf "%s\\n" ' + shellJson(sarif) + ' > "$1"',
      "    break",
      "  fi",
      "  shift",
      "done",
      'printf "%s\\n" ' + shellJson(native),
    ].join("\n"),
  );
}

function localBumblebee(fixture: Fixture): Record<string, string> {
  const catalog = join(fixture.dir, "catalog");
  mkdirSync(catalog);
  writeFileSync(join(catalog, "fixture.json"), "{}\n");
  const envelope = { schema_version: "0.1.0", scanner_name: "bumblebee", run_id: "fixture" };
  const finding = {
    ...envelope,
    record_type: "finding",
    finding_type: "package_exposure",
    catalog_id: "fixture-catalog",
    severity: "high",
    ecosystem: "npm",
    package_name: "fixture-package",
    version: "1.0.0",
    source_file: "package.json",
  };
  const summary = {
    ...envelope,
    record_type: "scan_summary",
    status: "complete",
    profile: "baseline",
    timed_out: false,
    package_records_emitted: 0,
    package_records_suppressed: 1,
    findings_emitted: 1,
    files_considered: 1,
  };
  tool(fixture, "bumblebee", 'printf "%s\\n" ' + shellJson(finding) + " " + shellJson(summary));
  return {
    KIT_BUMBLEBEE: "1",
    KIT_BUMBLEBEE_BIN: join(fixture.bin, "bumblebee"),
    KIT_BUMBLEBEE_CATALOG: catalog,
  };
}

it("preserves local Semgrep and Bumblebee findings in project air gap", posix, async (t) => {
  const fixture = securityFixture(t);
  localSemgrep(fixture, "0");
  const checks = await runSecurity(fixture, {
    ...localBumblebee(fixture),
    KIT_SEMGREP_CONFIG: "./rules.yml",
  });
  const semgrep = checkByName(checks, "semgrep SAST");
  assert.equal(semgrep.status, "fail");
  assert.equal(semgrep.evidenceStatus, "complete");
  assert.equal(semgrep.hasFindings, true);
  const source = semgrep.findingSources?.[0]?.evidence;
  assert.ok(source?.status === "located");
  assert.deepEqual(source.locations, [{ file: "sample.js", line: 1, pattern: "fixture-rule" }]);
  const bumblebee = checkByName(checks, "bumblebee (supply-chain)");
  assert.equal(bumblebee.status, "fail");
  assert.equal(bumblebee.evidenceStatus, "complete");
  assert.deepEqual(bumblebee.findingSources, [
    {
      severity: "high",
      package: { ecosystem: "npm", name: "fixture-package", version: "1.0.0" },
      evidence: {
        status: "missing",
        reported: [{ file: "package.json", pattern: "fixture-catalog" }],
      },
    },
  ]);
  assert.equal(existsSync(fixture.fetchWitness), false);
});

it("reports a missing JVM scan prerequisite as missing evidence", posix, async (t) => {
  const fixture = securityFixture(t);
  writeFileSync(join(fixture.dir, "build.gradle"), "");
  tool(fixture, "trivy", 'printf "%s\\n" scan > "$KIT_TEST_TOOL_WITNESS"\nexit 1');
  const checks = await runSecurity(fixture);
  const row = checkByName(checks, "trivy fs (gradle)");
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "missing");
  assert.equal(row.didNotRun, true);
  assert.equal(existsSync(fixture.toolWitness), false);
});

it("preserves the connected Semgrep version-check setting", posix, async (t) => {
  const fixture = securityFixture(t, false);
  localSemgrep(fixture, "1");
  const checks = await runSecurity(fixture, { KIT_SEMGREP_CONFIG: "./rules.yml" });
  const semgrep = checkByName(checks, "semgrep SAST");
  assert.equal(semgrep.status, "fail");
  assert.equal(semgrep.evidenceStatus, "complete");
  assert.equal(existsSync(fixture.fetchWitness), false);
});
