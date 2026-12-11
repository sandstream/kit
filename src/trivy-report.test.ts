import assert from "node:assert/strict";
import { it } from "node:test";
import { readTrivyReport } from "./trivy-report.js";

const trivy = { SchemaVersion: 2, ArtifactType: "filesystem", ArtifactName: "." };
function reportedHigh(pattern: string, file?: string, status: "missing" | "invalid" = "missing") {
  return {
    severity: "high",
    evidence: { status, reported: [{ ...(file === undefined ? {} : { file }), pattern }] },
  };
}

it("counts high Trivy findings only for the intended scan and failure status", () => {
  const report = JSON.stringify({
    ...trivy,
    Results: [
      {
        Target: "Dockerfile",
        Class: "config",
        Type: "dockerfile",
        Misconfigurations: [
          { ID: "first", Severity: "HIGH", Status: "FAIL", CauseMetadata: { StartLine: 8 } },
          { ID: "second", Severity: "LOW", Status: "FAIL" },
          { ID: "third", Severity: "CRITICAL", Status: "PASS" },
          { ID: "fourth", Severity: "HIGH", Status: "EXCEPTION" },
        ],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(report, "configuration"), {
    count: 1,
    findingSources: [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [{ file: "Dockerfile", line: 8, pattern: "first" }],
        },
      },
    ],
  });
  assert.deepEqual(readTrivyReport(report, "vulnerability"), { count: 0, gap: "missing" });
});

it("counts readable vulnerabilities beside damaged Trivy records", () => {
  const report = JSON.stringify({
    ...trivy,
    Results: [
      {
        Target: "pom.xml",
        Class: "lang-pkgs",
        Type: "pom",
        Vulnerabilities: [
          { VulnerabilityID: "CVE-2026-12345", Severity: "HIGH" },
          { VulnerabilityID: "CVE-2026-12346", Severity: "CRITICAL" },
          null,
        ],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(report, "vulnerability"), {
    count: 2,
    gap: "partial",
    findingSources: [
      reportedHigh("CVE-2026-12345", "pom.xml"),
      { ...reportedHigh("CVE-2026-12346", "pom.xml"), severity: "critical" },
    ],
  });
});

it("ignores unrelated secret rows without a package type", () => {
  const secret = { Target: "fixture.txt", Class: "secret", Secrets: [] };
  const npm = { Target: "package-lock.json", Class: "lang-pkgs", Type: "npm" };
  assert.deepEqual(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [npm, secret] }), "vulnerability"),
    { count: 0 },
  );
  assert.equal(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [secret] }), "vulnerability").gap,
    "missing",
  );
});

it("refuses clean configuration coverage when Trivy omitted declared failures", () => {
  const target = {
    Target: "Dockerfile",
    Class: "config",
    Type: "dockerfile",
    MisconfSummary: { Failures: 2 },
  };
  const missing = JSON.stringify({ ...trivy, Results: [target] });
  assert.deepEqual(readTrivyReport(missing, "configuration"), { count: 0, gap: "partial" });
  const withFinding = {
    ...target,
    Misconfigurations: [{ ID: "fixture", Severity: "HIGH", Status: "FAIL" }],
  };
  assert.deepEqual(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [withFinding] }), "configuration"),
    { count: 1, gap: "partial", findingSources: [reportedHigh("fixture", "Dockerfile")] },
  );
});

it("preserves jar findings but requires the matching JVM manifest for coverage", () => {
  const jar = {
    Target: "artifact.jar",
    Class: "lang-pkgs",
    Type: "jar",
    Vulnerabilities: [
      { VulnerabilityID: "CVE-2026-12345", Severity: "HIGH", PkgPath: "artifact.jar" },
    ],
  };
  const jarSource = reportedHigh("CVE-2026-12345", "artifact.jar");
  const pom = { Target: "pom.xml", Class: "lang-pkgs", Type: "pom" };
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [jar] }), "maven"), {
    count: 1,
    gap: "partial",
    findingSources: [jarSource],
  });
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "maven"), {
    count: 1,
    findingSources: [jarSource],
  });
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "gradle"), {
    count: 1,
    gap: "partial",
    findingSources: [jarSource],
  });
});

it("does not attach a Terraform line to a directory or accept an invalid line", () => {
  const finding = { ID: "rule", Severity: "HIGH", Status: "FAIL" };
  const result = { Target: "infra", Class: "config", Type: "terraform" };
  const input = JSON.stringify({
    ...trivy,
    Results: [
      { ...result, Misconfigurations: [{ ...finding, CauseMetadata: { StartLine: 2 } }] },
      {
        ...result,
        Target: "infra/main.tf",
        Misconfigurations: [{ ...finding, CauseMetadata: { StartLine: 0 } }],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(input, "configuration").findingSources, [
    reportedHigh("rule"),
    reportedHigh("rule", "infra/main.tf", "invalid"),
  ]);
});

it("requires an actual Terraform file and nested line metadata for source evidence", () => {
  const finding = { ID: "rule", Severity: "HIGH", Status: "FAIL" };
  const target = { Class: "config", Type: "terraform" };
  const raw = JSON.stringify({
    ...trivy,
    Results: [
      {
        ...target,
        Target: "infra.tf",
        Misconfigurations: [{ ...finding, CauseMetadata: { StartLine: 2 } }],
      },
      {
        ...target,
        Target: "infra.tf/main.tf",
        Misconfigurations: [
          { ...finding, CauseMetadata: 3 },
          { ...finding, CauseMetadata: { StartLine: 4 } },
          { ...finding, Severity: "CRITICAL", CauseMetadata: { StartLine: 4 } },
        ],
      },
    ],
  });
  const location = { file: "infra.tf/main.tf", line: 4, pattern: "rule" };
  assert.deepEqual(readTrivyReport(raw, "configuration", ["infra.tf/main.tf"]), {
    count: 4,
    findingSources: [
      reportedHigh("rule"),
      reportedHigh("rule", "infra.tf/main.tf", "invalid"),
      { severity: "high", evidence: { status: "located", locations: [location] } },
      { severity: "critical", evidence: { status: "located", locations: [location] } },
    ],
  });
});

it("matches expected Terraform directories and exact Dockerfile targets", () => {
  const results = [
    { Target: ".", Class: "config", Type: "terraform" },
    { Target: "infra", Class: "config", Type: "terraform" },
    { Target: "docker/Dockerfile", Class: "config", Type: "dockerfile" },
  ];
  const raw = JSON.stringify({ ...trivy, Results: results });
  const files = ["main.tf", "infra/a.tf", "infra/b.tf", "docker/Dockerfile"];
  assert.deepEqual(readTrivyReport(raw, "configuration", files), { count: 0 });
  assert.deepEqual(readTrivyReport(raw, "configuration", [...files, "compose.yaml"]), {
    count: 0,
    gap: "partial",
    note: "Trivy reported 3 of 4 expected configuration target(s)",
  });
  assert.equal(
    readTrivyReport('{"version":"2.1.0","runs":[]}', "configuration").gap,
    "unsupported",
  );
});

it("distinguishes omitted targets, invalid data and an unsupported schema", () => {
  assert.equal(readTrivyReport(JSON.stringify(trivy), "configuration").gap, "missing");
  assert.equal(readTrivyReport("{}", "configuration").gap, "malformed");
  assert.equal(
    readTrivyReport(JSON.stringify({ ...trivy, SchemaVersion: 9 }), "configuration").gap,
    "unsupported",
  );
  assert.equal(
    readTrivyReport(JSON.stringify({ ...trivy, Results: null }), "configuration").gap,
    "malformed",
  );
});

// Trimmed from `trivy config --format json .` (Trivy 0.76.1) in a fresh `git init` repository
// with one committed Terraform file opening port 22 to 0.0.0.0/0. Trivy reports a git root as
// "repository", a plain directory as "filesystem". Found by kit-research
// docs/research/vps-ssh-bruteforce-vs-kit.md.
const gitRootReport = {
  SchemaVersion: 2,
  Trivy: { Version: "0.76.1" },
  ArtifactName: ".",
  ArtifactType: "repository",
  Metadata: { Branch: "master", CommitMsg: "init" },
  Results: [
    { Target: "infra", Class: "config", Type: "terraform", MisconfSummary: { Successes: 70 } },
    {
      Target: "infra/main.tf",
      Class: "config",
      Type: "terraform",
      MisconfSummary: { Successes: 0, Failures: 1 },
      Misconfigurations: [{ ID: "AWS-0107", Severity: "HIGH", Status: "FAIL" }],
    },
  ],
};

it("reads a local git repository report like a filesystem report", () => {
  const expected = ["infra/main.tf"];
  const read = (doc: object) => readTrivyReport(JSON.stringify(doc), "configuration", expected);
  assert.deepEqual(read(gitRootReport), {
    count: 1,
    findingSources: [reportedHigh("AWS-0107", "infra/main.tf")],
  });
  assert.deepEqual(read(gitRootReport), read({ ...gitRootReport, ArtifactType: "filesystem" }));
});

it("still refuses a report of anything but the local tree", () => {
  for (const ArtifactType of ["container_image", "vm", "cyclonedx", "spdx", "aws_account"])
    assert.equal(
      readTrivyReport(JSON.stringify({ ...gitRootReport, ArtifactType }), "configuration").gap,
      "unsupported",
    );
  const remote = { ...gitRootReport, ArtifactName: "https://example.invalid/acme/infra" };
  assert.equal(readTrivyReport(JSON.stringify(remote), "configuration").gap, "unsupported");
});

it("keeps reported labels when multiple valid package rows match a Trivy advisory", () => {
  const report = readTrivyReport(
    JSON.stringify({
      ...trivy,
      Results: [
        {
          Class: "lang-pkgs",
          Type: "npm",
          Target: "package-lock.json",
          Packages: [4, 9, 12].map((line) => ({
            Name: "example",
            Version: "1.2.3",
            Locations: [{ StartLine: line }],
          })),
          Vulnerabilities: [
            {
              VulnerabilityID: "FIXTURE-ADVISORY",
              Severity: "HIGH",
              PkgName: "example",
              InstalledVersion: "1.2.3",
            },
          ],
        },
      ],
    }),
    "vulnerability",
  );
  assert.deepEqual(report, {
    count: 1,
    findingSources: [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "example", version: "1.2.3" },
        evidence: {
          status: "missing",
          reported: [{ file: "package-lock.json", pattern: "FIXTURE-ADVISORY" }],
        },
      },
    ],
  });
});

const gradleLock = "gradle.lockfile";
const otherLock = "other/gradle.lockfile";
const advisory = "CVE-2026-12345";
const vulnerable = {
  VulnerabilityID: advisory,
  Severity: "HIGH",
  PkgID: "fixture:lib:1.2.3",
  PkgName: "fixture:lib",
  InstalledVersion: "1.2.3",
};
const installed = {
  ID: vulnerable.PkgID,
  Name: vulnerable.PkgName,
  Version: vulnerable.InstalledVersion,
  Locations: [{ StartLine: 8 }],
};
const gradleResult = { Class: "lang-pkgs", Type: "gradle", Target: gradleLock };

function readGradle(...results: object[]) {
  return readTrivyReport(JSON.stringify({ ...trivy, Results: results }), "gradle");
}

it("binds a Gradle line to the unique matching package in the same result and file", () => {
  const report = readGradle({
    ...gradleResult,
    Packages: [
      { ...installed, Version: "2.0.0", Locations: [{ StartLine: 3 }] },
      { ...installed, FilePath: "./gradle.lockfile" },
    ],
    Vulnerabilities: [{ ...vulnerable, PkgPath: gradleLock }],
  });
  assert.deepEqual(report, {
    count: 1,
    findingSources: [
      {
        severity: "high",
        package: { ecosystem: "gradle", name: "fixture:lib", version: "1.2.3" },
        evidence: {
          status: "located",
          locations: [{ file: gradleLock, line: 8, pattern: advisory }],
        },
      },
    ],
  });
});

const unboundGradleCases = [
  {
    name: "a supplied package ID is absent from the inventory",
    record: { ...vulnerable, PkgID: "unknown" },
  },
  {
    name: "the package version differs",
    record: { ...vulnerable, InstalledVersion: "2.0.0" },
  },
  {
    name: "the package name differs",
    record: { ...vulnerable, PkgName: "fixture:other" },
  },
  {
    name: "two inventory records share the package identity",
    packages: [installed, { ...installed, Locations: [{ StartLine: 9 }] }],
  },
  {
    name: "a third valid inventory record follows a duplicate with no location",
    packages: [installed, { ...installed, Locations: [] }, installed],
  },
  {
    name: "a malformed inventory position comes before a valid duplicate",
    packages: [{ ...installed, Locations: [{ StartLine: 0 }] }, installed],
    status: "invalid",
  },
  {
    name: "a malformed inventory position comes after a valid duplicate",
    packages: [installed, { ...installed, Locations: [{ StartLine: 8, EndLine: 7 }] }],
    status: "invalid",
  },
  {
    name: "the inventory lists multiple physical start lines",
    packages: [{ ...installed, Locations: [{ StartLine: 8 }, { StartLine: 9 }] }],
    status: "invalid",
  },
  {
    name: "the inventory start line is not positive",
    packages: [{ ...installed, Locations: [{ StartLine: 0 }] }],
    status: "invalid",
  },
  {
    name: "the inventory span ends before it starts",
    packages: [{ ...installed, Locations: [{ StartLine: 8, EndLine: 7 }] }],
    status: "invalid",
  },
  {
    name: "the inventory omits optional locations",
    packages: [{ ID: installed.ID, Name: installed.Name, Version: installed.Version }],
  },
  {
    name: "the vulnerability points to a different lockfile",
    record: { ...vulnerable, PkgPath: otherLock },
    file: otherLock,
  },
  {
    name: "the vulnerability file path is malformed",
    record: { ...vulnerable, PkgPath: null },
    file: undefined,
    status: "invalid",
  },
  {
    name: "the package inventory points to a different lockfile",
    packages: [{ ...installed, FilePath: otherLock }],
  },
] as const;

for (const scenario of unboundGradleCases) {
  const { name, record, packages, file, status } = {
    record: vulnerable,
    packages: [installed],
    file: gradleLock,
    status: "missing" as const,
    ...scenario,
  };
  it(`keeps Gradle advisory labels without a line when ${name}`, () => {
    const result = readGradle({ ...gradleResult, Packages: packages, Vulnerabilities: [record] });
    assert.deepEqual(result, {
      count: 1,
      findingSources: [
        {
          ...reportedHigh(advisory, file, status),
          package: { ecosystem: "gradle", name: record.PkgName, version: record.InstalledVersion },
        },
      ],
    });
  });
}

it("cannot borrow a Gradle position from a separate result for the same target", () => {
  const result = readGradle(
    { ...gradleResult, Vulnerabilities: [vulnerable] },
    { ...gradleResult, Packages: [installed] },
  );
  assert.deepEqual(result.findingSources, [
    {
      ...reportedHigh(advisory, gradleLock),
      package: { ecosystem: "gradle", name: "fixture:lib", version: "1.2.3" },
    },
  ]);
});

it("keeps labels without a line for a remote or untyped package target", () => {
  const remote = "https://example.invalid/gradle.lockfile";
  const records = { Packages: [installed], Vulnerabilities: [vulnerable] };
  const results = [
    { ...gradleResult, ...records, Target: remote },
    { ...gradleResult, ...records, Type: undefined },
  ];
  const report = readTrivyReport(JSON.stringify({ ...trivy, Results: results }), "vulnerability");
  assert.equal(report.count, 2);
  assert.equal(report.gap, "partial");
  assert.deepEqual(report.findingSources, [
    {
      ...reportedHigh(advisory, remote),
      package: {
        ecosystem: "gradle",
        name: vulnerable.PkgName,
        version: vulnerable.InstalledVersion,
      },
    },
    reportedHigh(advisory, gradleLock),
  ]);
});

it("keeps explicit OS and binary paths but never locates their package findings", () => {
  const targets = [
    { Class: "os-pkgs", Type: "alpine", Target: "Alpine Linux", file: "lib/apk/db/installed" },
    { Class: "lang-pkgs", Type: "jar", Target: "app.jar", file: "app.jar" },
    { Class: "lang-pkgs", Type: "gobinary", Target: "tools/app", file: "tools/app" },
  ];
  const Results = targets.map(({ Class, Type, Target, file }) => ({
    Class,
    Type,
    Target,
    Packages: [{ ...installed, FilePath: file }],
    Vulnerabilities: [{ ...vulnerable, PkgPath: file }],
  }));
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results }), "vulnerability"), {
    count: 3,
    findingSources: targets.map(({ Type, file }) => ({
      ...reportedHigh(advisory, file),
      package: { ecosystem: Type, name: "fixture:lib", version: "1.2.3" },
    })),
  });
});

it("keeps only authorized configuration files and ignores nested code coordinates", () => {
  const file = "infra/nested/Dockerfile";
  const finding = { ID: "rule", Severity: "HIGH", Status: "FAIL" };
  const target = { Class: "config", Type: "dockerfile" };
  const raw = JSON.stringify({
    ...trivy,
    Results: [
      {
        ...target,
        Target: file,
        Misconfigurations: [
          { ...finding, ID: "direct", CauseMetadata: { StartLine: 2 } },
          { ...finding, ID: "absent" },
          {
            ...finding,
            ID: "nested",
            StartLine: 7,
            CauseMetadata: { Code: { Lines: [{ Number: 6 }] } },
          },
        ],
      },
      {
        ...target,
        Target: "infra/vendor/Dockerfile",
        Misconfigurations: [{ ...finding, ID: "vendor", CauseMetadata: { StartLine: 2 } }],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(raw, "configuration", [file]), {
    count: 4,
    findingSources: [
      {
        severity: "high",
        evidence: { status: "located", locations: [{ file, line: 2, pattern: "direct" }] },
      },
      reportedHigh("absent", file),
      reportedHigh("nested", file),
      reportedHigh("vendor"),
    ],
  });
});
