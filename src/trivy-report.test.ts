import assert from "node:assert/strict";
import { resolve } from "node:path";
import { it } from "node:test";
import { readTrivyReport } from "./trivy-report.js";

const expectedTarget = resolve("trivy-report-fixture");
const trivy = { SchemaVersion: 2, ArtifactType: "filesystem", ArtifactName: expectedTarget };
const jarFinding = {
  severity: "high",
  evidence: {
    status: "missing",
    reported: [{ file: "artifact.jar", pattern: "CVE-2026-12345" }],
  },
};

it("binds repository coverage and source positions to the requested absolute target", () => {
  const finding = {
    ID: "fixture",
    Severity: "HIGH",
    Status: "FAIL",
    CauseMetadata: { StartLine: 8 },
  };
  const Results = [
    { Target: "Dockerfile", Class: "config", Type: "dockerfile", Misconfigurations: [finding] },
  ];
  const read = (ArtifactName: string) =>
    readTrivyReport(
      JSON.stringify({ ...trivy, ArtifactType: "repository", ArtifactName, Results }),
      "configuration",
      expectedTarget,
    );
  const nativeName =
    process.platform === "win32" ? expectedTarget.replaceAll("\\", "/") : expectedTarget;
  const matching = read(nativeName);
  assert.equal(matching.gap, undefined);
  assert.deepEqual(matching.findingSources?.[0]?.evidence, {
    status: "located",
    locations: [{ file: "Dockerfile", line: 8, pattern: finding.ID }],
  });

  for (const unverifiedTarget of [".", resolve("another-trivy-report-fixture")]) {
    const partial = read(unverifiedTarget);
    assert.equal(partial.gap, "partial");
    assert.equal(partial.count, 1);
    const source = partial.findingSources?.[0];
    assert.ok(source);
    assert.equal(source.severity, "high");
    assert.notEqual(source.evidence.status, "located");
    assert.deepEqual(
      source.evidence.reported?.map(({ pattern }) => pattern),
      [finding.ID],
    );
  }
});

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
  assert.deepEqual(readTrivyReport(report, "configuration", expectedTarget), {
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
  assert.deepEqual(readTrivyReport(report, "vulnerability", expectedTarget), {
    count: 0,
    gap: "missing",
  });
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
  assert.deepEqual(readTrivyReport(report, "vulnerability", expectedTarget), {
    count: 2,
    gap: "partial",
    findingSources: [
      {
        severity: "high",
        evidence: {
          status: "missing",
          reported: [{ file: "pom.xml", pattern: "CVE-2026-12345" }],
        },
      },
      {
        severity: "critical",
        evidence: {
          status: "missing",
          reported: [{ file: "pom.xml", pattern: "CVE-2026-12346" }],
        },
      },
    ],
  });
});

it("preserves dependency labels without inventing a line or treating an OS name as a path", () => {
  const finding = {
    VulnerabilityID: "CVE-2026-12345",
    Severity: "HIGH",
    PkgName: "example",
    InstalledVersion: "1.2.3",
  };
  const raw = JSON.stringify({
    ...trivy,
    Results: [
      {
        Class: "lang-pkgs",
        Type: "npm",
        Target: "example/package-lock.json",
        Vulnerabilities: [finding, { ...finding, PkgPath: "nested/package-lock.json" }],
      },
      {
        Class: "os-pkgs",
        Type: "alpine",
        Target: "Alpine Linux 3.22",
        Vulnerabilities: [finding],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(raw, "vulnerability", expectedTarget), {
    count: 3,
    findingSources: [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "example", version: "1.2.3" },
        evidence: {
          status: "missing",
          reported: [{ file: "example/package-lock.json", pattern: finding.VulnerabilityID }],
        },
      },
      {
        severity: "high",
        package: { ecosystem: "npm", name: "example", version: "1.2.3" },
        evidence: {
          status: "missing",
          reported: [{ file: "nested/package-lock.json", pattern: finding.VulnerabilityID }],
        },
      },
      {
        severity: "high",
        package: { ecosystem: "alpine", name: "example", version: "1.2.3" },
        evidence: { status: "missing", reported: [{ pattern: finding.VulnerabilityID }] },
      },
    ],
  });
});

it("ignores unrelated secret rows without a package type", () => {
  const secret = { Target: "fixture.txt", Class: "secret", Secrets: [] };
  const npm = { Target: "package-lock.json", Class: "lang-pkgs", Type: "npm" };
  assert.deepEqual(
    readTrivyReport(
      JSON.stringify({ ...trivy, Results: [npm, secret] }),
      "vulnerability",
      expectedTarget,
    ),
    { count: 0 },
  );
  assert.equal(
    readTrivyReport(
      JSON.stringify({ ...trivy, Results: [secret] }),
      "vulnerability",
      expectedTarget,
    ).gap,
    "missing",
  );
});

it("binds a reported lockfile line only to an exact, unambiguous package in the target", () => {
  const record = {
    VulnerabilityID: "CVE-2026-12345",
    Severity: "HIGH",
    PkgName: "example",
    InstalledVersion: "1.2.3",
  };
  const raw = JSON.stringify({
    ...trivy,
    Results: [
      {
        Class: "lang-pkgs",
        Type: "npm",
        Target: "package-lock.json",
        Packages: [
          { ID: "wrong", Name: record.PkgName, Version: "2.0.0", Locations: [{ StartLine: 2 }] },
          { ID: "one", Name: record.PkgName, Version: "1.2.3", Locations: [{ StartLine: 8 }] },
          { ID: "two", Name: record.PkgName, Version: "1.2.3", Locations: [{ StartLine: 13 }] },
          {
            ID: "other-file",
            Name: record.PkgName,
            Version: "1.2.3",
            FilePath: "other/package-lock.json",
            Locations: [{ StartLine: 19 }],
          },
          { ID: "invalid", Name: record.PkgName, Version: "1.2.3", Locations: [{ StartLine: 0 }] },
        ],
        Vulnerabilities: [
          { ...record, PkgID: "two" },
          record,
          { ...record, PkgID: "missing" },
          { ...record, PkgID: "one", PkgPath: "other/package-lock.json" },
          { ...record, PkgID: "other-file" },
          { ...record, PkgID: "invalid" },
        ],
      },
    ],
  });
  const unverified = readTrivyReport(raw, "vulnerability", expectedTarget);
  assert.deepEqual(unverified.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: "package-lock.json", pattern: record.VulnerabilityID }],
  });
  const witnessed = readTrivyReport(raw, "vulnerability", expectedTarget, [], (file) => {
    assert.equal(file, "package-lock.json");
    return new Map([[JSON.stringify([record.PkgName, record.InstalledVersion]), 13]]);
  });
  assert.deepEqual(
    witnessed.findingSources?.map(({ evidence }) => evidence),
    [
      {
        status: "located",
        locations: [{ file: "package-lock.json", line: 13, pattern: record.VulnerabilityID }],
      },
      {
        status: "invalid",
        reported: [{ file: "package-lock.json", pattern: record.VulnerabilityID }],
      },
      {
        status: "missing",
        reported: [{ file: "package-lock.json", pattern: record.VulnerabilityID }],
      },
      {
        status: "missing",
        reported: [{ file: "other/package-lock.json", pattern: record.VulnerabilityID }],
      },
      {
        status: "missing",
        reported: [{ file: "package-lock.json", pattern: record.VulnerabilityID }],
      },
      {
        status: "invalid",
        reported: [{ file: "package-lock.json", pattern: record.VulnerabilityID }],
      },
    ],
  );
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
    expectedTarget,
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

it("keeps an npm advisory without attributing a line or file outside the scan root", () => {
  const finding = {
    VulnerabilityID: "FIXTURE-ADVISORY",
    Severity: "HIGH",
    PkgID: "fixture-id",
    PkgName: "example",
    InstalledVersion: "1.2.3",
  };
  const packages = [
    { ID: "fixture-id", Name: "example", Version: "1.2.3", Locations: [{ StartLine: 2 }] },
  ];
  const resultFor = (target: string) => ({
    Class: "lang-pkgs",
    Type: "npm",
    Target: target,
    Packages: packages,
    Vulnerabilities: [finding],
  });
  const read = (ArtifactName: string, targets: string[]) =>
    readTrivyReport(
      JSON.stringify({ ...trivy, ArtifactName, Results: targets.map(resultFor) }),
      "vulnerability",
      expectedTarget,
      [],
      (file) => {
        assert.fail("Must not look up an unbound file: " + file);
      },
    );
  const targets = ["/outside/package-lock.json", "../npm-shrinkwrap.json", "C:package-lock.json"];
  const report = read(expectedTarget, targets);
  assert.equal(report.count, targets.length);
  assert.equal(report.gap, undefined);
  assert.deepEqual(
    report.findingSources?.map(({ evidence }) => evidence),
    targets.map(() => ({
      status: "missing",
      reported: [{ pattern: finding.VulnerabilityID }],
    })),
  );
  const foreign = read(resolve("wrong-trivy-report-fixture"), ["package-lock.json"]);
  assert.equal(foreign.count, 1);
  assert.equal(foreign.gap, "partial");
  assert.deepEqual(foreign.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: "package-lock.json", pattern: finding.VulnerabilityID }],
  });
});

it("retains a Trivy advisory ID when package metadata and the reported path are unsafe", () => {
  const raw = JSON.stringify({
    ...trivy,
    Results: [
      {
        Class: "lang-pkgs",
        Type: "npm",
        Target: "nested/package-lock.json",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-2026-12345",
            Severity: "HIGH",
            PkgName: "bad\nname",
            InstalledVersion: "1.2.3",
            PkgPath: "nested/\x1b[31mpackage-lock.json",
          },
        ],
      },
    ],
  });
  assert.deepEqual(readTrivyReport(raw, "vulnerability", expectedTarget), {
    count: 1,
    findingSources: [
      {
        severity: "high",
        evidence: { status: "invalid", reported: [{ pattern: "CVE-2026-12345" }] },
      },
    ],
  });
});

it("refuses clean configuration coverage when Trivy omitted declared failures", () => {
  const target = {
    Target: "Dockerfile",
    Class: "config",
    Type: "dockerfile",
    MisconfSummary: { Failures: 2 },
  };
  const missing = JSON.stringify({ ...trivy, Results: [target] });
  assert.deepEqual(readTrivyReport(missing, "configuration", expectedTarget), {
    count: 0,
    gap: "partial",
  });
  const withFinding = {
    ...target,
    Misconfigurations: [{ ID: "fixture", Severity: "HIGH", Status: "FAIL" }],
  };
  assert.deepEqual(
    readTrivyReport(
      JSON.stringify({ ...trivy, Results: [withFinding] }),
      "configuration",
      expectedTarget,
    ),
    {
      count: 1,
      gap: "partial",
      findingSources: [
        {
          severity: "high",
          evidence: { status: "missing", reported: [{ file: "Dockerfile", pattern: "fixture" }] },
        },
      ],
    },
  );
});

it("preserves jar findings but requires the matching JVM manifest for coverage", () => {
  const jar = {
    Target: "artifact.jar",
    Class: "lang-pkgs",
    Type: "jar",
    Vulnerabilities: [{ VulnerabilityID: "CVE-2026-12345", Severity: "HIGH" }],
  };
  const pom = { Target: "pom.xml", Class: "lang-pkgs", Type: "pom" };
  assert.deepEqual(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [jar] }), "maven", expectedTarget),
    {
      count: 1,
      gap: "partial",
      findingSources: [jarFinding],
    },
  );
  assert.deepEqual(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "maven", expectedTarget),
    {
      count: 1,
      findingSources: [jarFinding],
    },
  );
  assert.deepEqual(
    readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "gradle", expectedTarget),
    {
      count: 1,
      gap: "partial",
      findingSources: [jarFinding],
    },
  );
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
  assert.deepEqual(readTrivyReport(input, "configuration", expectedTarget).findingSources, [
    { severity: "high", evidence: { status: "missing", reported: [{ pattern: "rule" }] } },
    {
      severity: "high",
      evidence: { status: "invalid", reported: [{ file: "infra/main.tf", pattern: "rule" }] },
    },
  ]);
});

it("matches expected Terraform directories and exact Dockerfile targets", () => {
  const results = [
    { Target: ".", Class: "config", Type: "terraform" },
    { Target: "infra", Class: "config", Type: "terraform" },
    { Target: "docker/Dockerfile", Class: "config", Type: "dockerfile" },
  ];
  const raw = JSON.stringify({ ...trivy, Results: results });
  const files = ["main.tf", "infra/a.tf", "infra/b.tf", "docker/Dockerfile"];
  assert.deepEqual(readTrivyReport(raw, "configuration", expectedTarget, files), { count: 0 });
  assert.deepEqual(
    readTrivyReport(raw, "configuration", expectedTarget, [...files, "compose.yaml"]),
    {
      count: 0,
      gap: "partial",
      note: "Trivy reported 3 of 4 expected configuration target(s)",
    },
  );
  assert.equal(
    readTrivyReport('{"version":"2.1.0","runs":[]}', "configuration", expectedTarget).gap,
    "unsupported",
  );
});

it("distinguishes omitted targets, invalid data and an unsupported schema", () => {
  assert.equal(
    readTrivyReport(JSON.stringify(trivy), "configuration", expectedTarget).gap,
    "missing",
  );
  assert.equal(readTrivyReport("{}", "configuration", expectedTarget).gap, "malformed");
  assert.equal(
    readTrivyReport(JSON.stringify({ ...trivy, SchemaVersion: 9 }), "configuration", expectedTarget)
      .gap,
    "unsupported",
  );
  assert.equal(
    readTrivyReport(JSON.stringify({ ...trivy, Results: null }), "configuration", expectedTarget)
      .gap,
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
  ArtifactName: expectedTarget,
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
  const read = (doc: object) =>
    readTrivyReport(JSON.stringify(doc), "configuration", expectedTarget, expected);
  const reported = read(gitRootReport);
  assert.equal(reported.gap, undefined);
  assert.equal(reported.count, 1);
  assert.deepEqual(read(gitRootReport), read({ ...gitRootReport, ArtifactType: "filesystem" }));
});

it("still refuses a report of anything but the local tree", () => {
  for (const ArtifactType of ["container_image", "vm", "cyclonedx", "spdx", "aws_account"])
    assert.equal(
      readTrivyReport(
        JSON.stringify({ ...gitRootReport, ArtifactType }),
        "configuration",
        expectedTarget,
      ).gap,
      "unsupported",
    );
  const remote = { ...gitRootReport, ArtifactName: "https://example.invalid/acme/infra" };
  const unbound = readTrivyReport(JSON.stringify(remote), "configuration", expectedTarget);
  assert.equal(unbound.gap, "unsupported");
  assert.equal(unbound.count, 1);
  assert.deepEqual(unbound.findingSources?.[0]?.evidence, {
    status: "missing",
    reported: [{ file: "infra/main.tf", pattern: "AWS-0107" }],
  });
});
