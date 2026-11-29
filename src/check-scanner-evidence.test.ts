import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { it, type TestContext } from "node:test";
import { cliFixtureEnv, GITIGNORE_CONTENT, runCli } from "./cli-run.test-support.js";
import { makeFixture, toml, tool, type Fixture } from "./commands/scan.test-support.js";
import type { FindingSource } from "./reported-source-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const posix = { skip: process.platform === "win32" ? "scanner fixtures use POSIX shell" : false };

const osvName = "osv-scanner (deps)";
const trivyFsName = "trivy container scan";
const trivyConfigName = "trivy config (IaC)";
const trivyJvmName = "trivy fs (gradle)";

interface Reply {
  report: unknown;
  exit?: number;
  interrupted?: true;
}

interface CheckRow {
  name: string;
  status: string;
  didNotRun?: true;
  scanIncomplete?: true;
  hasFindings?: true;
  evidenceStatus?: string;
  findingSources?: FindingSource[];
  detail: string;
}

function reply({ report, exit = 0, interrupted }: Reply): string {
  const end = interrupted ? 'kill -TERM "$$"' : "exit " + exit;
  return "printf '%s\\n' '" + JSON.stringify(report).replaceAll("'", "'\\''") + "'\n" + end;
}

const expectedTrivyRoot = "fixture-trivy-root";

function trivyReply(response: Reply, root: string): string {
  const { report } = response;
  if (
    report &&
    typeof report === "object" &&
    "ArtifactName" in report &&
    report.ArtifactName === expectedTrivyRoot
  ) {
    return reply({ ...response, report: { ...report, ArtifactName: root } });
  }
  return reply(response);
}

const gitConfig = { GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };

function setupGit(fixture: Fixture): void {
  // Compare scanner health with the required Git inspection and lockfile check satisfied.
  const git = execFileSync("which", ["git"], { encoding: "utf8" }).trim();
  const options = { cwd: fixture.dir, env: { ...cliFixtureEnv(fixture.dir), ...gitConfig } };
  symlinkSync(git, join(fixture.bin, "git"));
  execFileSync(git, ["init", "-q", "--template="], options);
  writeFileSync(join(fixture.dir, ".gitignore"), GITIGNORE_CONTENT);
  writeFileSync(
    join(fixture.dir, "package-lock.json"),
    '{"name":"t","lockfileVersion":3,"packages":{"":{"name":"t"}}}',
  );
  writeFileSync(join(fixture.dir, "go.sum"), "");
  execFileSync(git, ["add", "--", "package-lock.json", "go.sum"], options);
}

async function inspect(
  t: TestContext,
  osv: Reply,
  fs: Reply,
  config = fs,
  options: { compose?: true; mode?: "default" | "lenient"; pip?: Reply } = {},
) {
  const fixture = makeFixture();
  t.after(() => rmTemp(fixture.dir));
  if (options.mode) setupGit(fixture);
  toml(fixture, "version = 1\n[memory]\ntrack_findings = false\n");
  writeFileSync(join(fixture.dir, "Dockerfile"), "FROM scratch\nUSER 65532\n");
  if (options.compose)
    writeFileSync(join(fixture.dir, "compose.yaml"), "services:\n  fixture:\n    image: scratch\n");
  writeFileSync(
    join(fixture.dir, "go.mod"),
    "module example.test/kit-proof\n\ngo 1.24\n\nrequire example.test/test-package v1.0.0\n",
  );
  writeFileSync(join(fixture.dir, "build.gradle"), "");
  writeFileSync(
    join(fixture.dir, "gradle.lockfile"),
    "# fixture\n# dependency rows\nexample:example:1.2.3=runtimeClasspath\n",
  );
  tool(fixture, "osv-scanner", reply(osv));
  if (options.pip) {
    writeFileSync(join(fixture.dir, "requirements.txt"), "example==1.2.3\n");
    tool(fixture, "pip-audit", reply(options.pip));
  }
  const root = realpathSync(fixture.dir);
  tool(
    fixture,
    "trivy",
    [
      '[ "$2" = "$KIT_TEST_TRIVY_ROOT" ] || exit 3',
      'case "$1" in',
      "config)",
      trivyReply(config, root),
      ";;",
      "*)",
      trivyReply(fs, root),
      ";;",
      "esac",
    ].join("\n"),
  );
  const flags =
    options.mode === "default" ? [] : [options.mode === "lenient" ? "--lenient" : "--strict"];
  const run = await runCli(["check", "--category", "security", "--json", ...flags], fixture.dir, {
    PATH: fixture.bin,
    KIT_AIRGAP: "0",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_AUDIT_ANCHOR: "0",
    KIT_ADVISORIES: "0",
    KIT_BUMBLEBEE: "0",
    KIT_SEMGREP_CONFIG: "",
    KIT_TEST_TRIVY_ROOT: root,
    ...(options.mode ? gitConfig : {}),
  });
  assert.ok(run.stdout.startsWith("{"), run.stdout + run.stderr);
  const out = JSON.parse(run.stdout) as { checks: CheckRow[] };
  return {
    exitCode: run.exitCode,
    rows: out.checks,
    row(name: string) {
      const row = out.checks.find((candidate) => candidate.name === name);
      assert.ok(row, "missing check row: " + name);
      return row;
    },
  };
}

const emptyOsv = { results: [] };
const coveredOsv = {
  results: [
    {
      source: { path: "go.mod", type: "lockfile" },
      packages: [
        { package: { name: "example.test/test-package", version: "1.0.0", ecosystem: "Go" } },
      ],
    },
  ],
};
const trivy = {
  SchemaVersion: 2,
  ArtifactName: expectedTrivyRoot,
  ArtifactType: "filesystem",
};
const emptyFs = {
  ...trivy,
  Results: [{ Target: "gradle.lockfile", Class: "lang-pkgs", Type: "gradle" }],
};
const emptyIac = {
  ...trivy,
  Results: [{ Target: "Dockerfile", Class: "config", Type: "dockerfile" }],
};

it(
  "refuses to verify malformed scanner envelopes after an exit status of zero",
  posix,
  async (t) => {
    const malformed = { report: {} };
    const result = await inspect(t, malformed, malformed);
    assert.equal(result.exitCode, 1);
    for (const name of [osvName, trivyFsName, trivyConfigName, trivyJvmName]) {
      const row = result.row(name);
      assert.equal(row.status, "warn", JSON.stringify(row));
      assert.equal(row.didNotRun, true, JSON.stringify(row));
      assert.equal(row.evidenceStatus, "malformed");
    }
  },
);

it("refuses to verify valid-looking empty reports from failed scanners", posix, async (t) => {
  const result = await inspect(
    t,
    { report: emptyOsv, exit: 127 },
    { report: emptyFs, exit: 2 },
    { report: emptyIac, exit: 2 },
  );
  assert.equal(result.exitCode, 1);
  for (const name of [osvName, trivyFsName, trivyConfigName, trivyJvmName]) {
    const row = result.row(name);
    assert.equal(row.status, "warn", JSON.stringify(row));
    assert.equal(row.didNotRun, true, JSON.stringify(row));
    assert.equal(row.evidenceStatus, "unavailable");
  }
});

it("accepts separately covered empty reports from successful scanners", posix, async (t) => {
  const result = await inspect(
    t,
    { report: coveredOsv },
    { report: emptyFs },
    { report: emptyIac },
  );
  for (const name of [osvName, trivyFsName, trivyConfigName, trivyJvmName]) {
    const row = result.row(name);
    assert.equal(row.status, "pass", JSON.stringify(row));
    assert.equal(row.didNotRun, undefined);
    assert.equal(row.evidenceStatus, "complete-empty");
  }
});

it("reports pip-audit and Trivy dependency finding sources in the CLI JSON", posix, async (t) => {
  const vulnerability = {
    VulnerabilityID: "CVE-2026-12345",
    Severity: "HIGH",
    PkgName: "example:example",
    InstalledVersion: "1.2.3",
  };
  const result = await inspect(
    t,
    { report: coveredOsv },
    {
      report: {
        ...trivy,
        Results: [
          {
            ...emptyFs.Results[0],
            Packages: [
              {
                ID: "example",
                Name: vulnerability.PkgName,
                Version: "1.2.3",
                Locations: [{ StartLine: 3 }],
              },
            ],
            Vulnerabilities: [{ ...vulnerability, PkgID: "example" }],
          },
        ],
      },
    },
    { report: emptyIac },
    {
      pip: {
        exit: 1,
        report: {
          dependencies: [
            {
              name: "example",
              version: "1.2.3",
              vulns: [{ id: "PYSEC-2026-1", fix_versions: [] }],
            },
          ],
          fixes: [],
        },
      },
    },
  );
  assert.equal(result.exitCode, 1);
  const pip = result.row("pip-audit");
  assert.equal(pip.evidenceStatus, "complete");
  assert.deepEqual(pip.findingSources, [
    {
      package: { ecosystem: "pypi", name: "example", version: "1.2.3" },
      evidence: {
        status: "located",
        locations: [{ file: "requirements.txt", line: 1, pattern: "PYSEC-2026-1" }],
      },
    },
  ]);
  for (const name of [trivyFsName, trivyJvmName]) {
    const row = result.row(name);
    assert.equal(row.evidenceStatus, "complete");
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        package: { ecosystem: "gradle", name: "example:example", version: "1.2.3" },
        evidence: {
          status: "located",
          locations: [{ file: "gradle.lockfile", line: 3, pattern: "CVE-2026-12345" }],
        },
      },
    ]);
  }
});

it(
  "rejects an empty successful OSV report without evidence of the planned file",
  posix,
  async (t) => {
    const result = await inspect(
      t,
      { report: emptyOsv },
      { report: emptyFs },
      { report: emptyIac },
    );
    const row = result.row(osvName);
    assert.equal(result.exitCode, 1);
    assert.equal(row.status, "warn");
    assert.equal(row.evidenceStatus, "missing");
    assert.equal(row.didNotRun, true);
    assert.match(row.detail, /omitted dependency files: go\.mod/);
  },
);

it("keeps findings when a scanner returns a damaged or interrupted report", posix, async (t) => {
  const result = await inspect(
    t,
    {
      report: {
        results: [
          {
            packages: [
              {
                package: { name: "proof-package", ecosystem: "npm", version: "1.0.0" },
                vulnerabilities: [{ id: "test-advisory" }, null],
              },
            ],
          },
        ],
      },
      exit: 1,
    },
    {
      report: {
        ...emptyFs,
        Results: [
          {
            ...emptyFs.Results[0],
            Vulnerabilities: [{ VulnerabilityID: "CVE-2026-12345", Severity: "HIGH" }],
          },
        ],
      },
      exit: 2,
    },
    { report: trivy },
  );
  for (const name of [osvName, trivyFsName, trivyJvmName]) {
    const row = result.row(name);
    assert.equal(row.hasFindings, true);
    assert.equal(row.didNotRun, true);
    assert.equal(row.evidenceStatus, "partial");
    assert.match(row.detail, /1 .*vulnerabilit|1 .*CVE/);
  }
  assert.equal(result.row(trivyConfigName).evidenceStatus, "missing");
  assert.equal(result.row(trivyConfigName).didNotRun, true);
});

it(
  "keeps absent OSV targets and unrelated Trivy targets separate from clean scans",
  posix,
  async (t) => {
    const npmOnly = {
      ...trivy,
      Results: [{ Target: "package-lock.json", Class: "lang-pkgs", Type: "npm" }],
    };
    const result = await inspect(
      t,
      { report: emptyOsv, exit: 128 },
      { report: npmOnly },
      { report: emptyIac },
    );
    assert.equal(result.row(osvName).evidenceStatus, "missing");
    assert.equal(result.row(osvName).didNotRun, true);
    assert.equal(result.row(trivyJvmName).evidenceStatus, "missing");
    assert.equal(result.row(trivyJvmName).didNotRun, true);
    assert.equal(result.row(trivyFsName).evidenceStatus, "complete-empty");
  },
);

it(
  "rejects a stopped scanner which printed an empty report before interruption",
  posix,
  async (t) => {
    const result = await inspect(
      t,
      { report: emptyOsv, interrupted: true },
      { report: emptyFs, interrupted: true },
      { report: emptyIac },
    );
    for (const name of [osvName, trivyFsName, trivyJvmName]) {
      const row = result.row(name);
      assert.equal(row.evidenceStatus, "unavailable");
      assert.equal(row.didNotRun, true);
      assert.match(row.detail, /without an exit status/);
    }
    assert.equal(result.row(trivyConfigName).evidenceStatus, "complete-empty");
  },
);

it("requires Trivy coverage to identify the requested project", posix, async (t) => {
  const otherRoot = resolve("other-trivy-fixture");
  const result = await inspect(
    t,
    { report: coveredOsv },
    { report: { ...emptyFs, ArtifactName: otherRoot } },
    { report: { ...emptyIac, ArtifactName: otherRoot } },
  );
  for (const name of [trivyFsName, trivyConfigName, trivyJvmName]) {
    const row = result.row(name);
    assert.equal(row.evidenceStatus, "partial", name);
    assert.equal(row.didNotRun, true, name);
    assert.match(row.detail, /does not identify the requested source/);
  }
});

it(
  "keeps default scanner health red when Trivy omits a discovered Compose file",
  posix,
  async (t) => {
    const osv = { report: coveredOsv };
    const fs = { report: emptyFs };
    const config = { report: emptyIac };
    const normal = await inspect(t, osv, fs, config, { compose: true, mode: "default" });
    assert.equal(normal.row(".env gitignored").status, "pass");
    const partial = normal.row(trivyConfigName);
    assert.equal(partial.status, "warn");
    assert.equal(partial.didNotRun, true);
    assert.equal(partial.evidenceStatus, "partial");
    assert.match(partial.detail, /reported 1 of 2 expected/);
    assert.equal(normal.exitCode, 1, JSON.stringify(normal.rows.filter((r) => r.didNotRun)));
    const lenient = await inspect(t, osv, fs, config, { compose: true, mode: "lenient" });
    assert.equal(lenient.row(".env gitignored").status, "pass");
    assert.equal(lenient.row(trivyConfigName).evidenceStatus, "partial");
    assert.equal(
      lenient.exitCode,
      0,
      JSON.stringify(lenient.rows.filter((r) => r.status === "fail")),
    );
  },
);
