import assert from "node:assert/strict";
import { it } from "node:test";
import { readTrivyReport } from "./trivy-report.js";

const trivy = { SchemaVersion: 2, ArtifactType: "filesystem", ArtifactName: "." };
const missingHigh = { severity: "high", evidence: { status: "missing" } };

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
    findingSources: [missingHigh, { severity: "critical", evidence: { status: "missing" } }],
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
    { count: 1, gap: "partial", findingSources: [missingHigh] },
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
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [jar] }), "maven"), {
    count: 1,
    gap: "partial",
    findingSources: [missingHigh],
  });
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "maven"), {
    count: 1,
    findingSources: [missingHigh],
  });
  assert.deepEqual(readTrivyReport(JSON.stringify({ ...trivy, Results: [pom, jar] }), "gradle"), {
    count: 1,
    gap: "partial",
    findingSources: [missingHigh],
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
    missingHigh,
    { severity: "high", evidence: { status: "invalid" } },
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
      missingHigh,
      { severity: "high", evidence: { status: "invalid" } },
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
  assert.deepEqual(read(gitRootReport), { count: 1, findingSources: [missingHigh] });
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
