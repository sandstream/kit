import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { readTrivyReport } from "./scan-trivy-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const localReport = (root: string) => ({
  SchemaVersion: 2,
  ArtifactType: "filesystem",
  ArtifactName: root,
});
const pkg = { ID: "fixture@1.0.0", Name: "fixture", Version: "1.0.0" };
const target = { Class: "lang-pkgs", Type: "npm", Target: "package-lock.json", Packages: [pkg] };

it("requires the requested absolute local artifact before crediting repository coverage", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-trivy-artifact-")));
  try {
    writeFileSync(join(root, "Dockerfile"), "FROM scratch\n");
    const finding = {
      ID: "fixture",
      Severity: "HIGH",
      Status: "FAIL",
      CauseMetadata: { StartLine: 1 },
    };
    const Results = [
      {
        Target: "Dockerfile",
        Class: "config",
        Type: "dockerfile",
        MisconfSummary: { Failures: 1 },
        Misconfigurations: [finding],
      },
    ];
    const read = (ArtifactName: string) =>
      readTrivyReport(
        JSON.stringify({ ...localReport(root), ArtifactType: "repository", ArtifactName, Results }),
        "trivy-config",
        root,
        root,
        { expectedConfig: ["Dockerfile"] },
      );
    const nativeName = process.platform === "win32" ? root.replaceAll("\\", "/") : root;
    const matching = read(nativeName);
    assert.equal(matching.evidence.status, "complete");
    assert.equal(matching.findings[0]?.line, 1);

    for (const wrongTarget of [
      ".",
      join(root, "another-root"),
      "https://example.invalid/acme/infra",
    ]) {
      const partial = read(wrongTarget);
      assert.equal(partial.evidence.status, "partial");
      assert.deepEqual(
        partial.findings.map(({ id, level, line }) => [id, level, line]),
        [[finding.ID, "error", undefined]],
      );
    }
  } finally {
    await rmTemp(root);
  }
});

it("requires a real local target and distinguishes no inventory from checked packages", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-trivy-scope-")));
  try {
    writeFileSync(join(root, "package-lock.json"), "{}");
    const read = (value: object) => readTrivyReport(JSON.stringify(value), "trivy-fs", root, root);
    assert.equal(read(localReport(root)).evidence.status, "not-applicable");
    assert.deepEqual(read({ ...localReport(root), Results: [target] }).evidence, {
      status: "complete",
      packageCount: 1,
    });
    const finding = {
      VulnerabilityID: "CVE-FIXTURE",
      PkgName: pkg.Name,
      InstalledVersion: pkg.Version,
    };
    const damaged = read({
      ...localReport(root),
      Results: [{ ...target, Target: "../package-lock.json", Vulnerabilities: [finding] }],
    });
    assert.equal(damaged.evidence.status, "partial");
    assert.deepEqual(
      damaged.findings.map(({ id }) => id),
      ["CVE-FIXTURE"],
    );
    assert.equal(
      read({
        ...localReport(root),
        Results: [{ ...target, Vulnerabilities: [{ ...finding, InstalledVersion: "2.0.0" }] }],
      }).evidence.status,
      "partial",
    );
    assert.equal(
      read({
        ...localReport(root),
        Results: [{ ...target, Vulnerabilities: [{ ...finding, Severity: {} }] }],
      }).evidence.status,
      "partial",
    );
    assert.deepEqual(readTrivyReport("{}", "trivy-fs", root, root).evidence.status, "partial");
  } finally {
    await rmTemp(root);
  }
});

it("requires configuration check counts and reconciliation of reported failures", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-trivy-config-scope-")));
  try {
    writeFileSync(join(root, "Dockerfile"), "FROM scratch\n");
    const config = { Class: "config", Type: "dockerfile", Target: "Dockerfile" };
    const read = (row: object) =>
      readTrivyReport(
        JSON.stringify({
          ...localReport(root),
          Results: [{ ...config, ...row }],
        }),
        "trivy-config",
        root,
        root,
      );
    assert.deepEqual(read({ MisconfSummary: { Successes: 27, Failures: 0 } }).evidence, {
      status: "complete",
      checkCount: 27,
    });
    assert.equal(
      read({ MisconfSummary: { Successes: 26, Failures: 1 } }).evidence.status,
      "partial",
    );
    const result = read({
      MisconfSummary: { Successes: 26, Failures: 1 },
      Misconfigurations: [
        { ID: "PASS", Status: "PASS" },
        { ID: "FAIL", Status: "FAIL", Severity: "LOW" },
      ],
    });
    assert.equal(result.evidence.status, "complete");
    assert.deepEqual(
      result.findings.map(({ id }) => id),
      ["FAIL"],
    );
  } finally {
    await rmTemp(root);
  }
});

const imageId = "sha256:" + "a".repeat(64);
const otherImageId = "sha256:" + "b".repeat(64);
const imageTag = "alpine:3.23";
const imageDigest = "alpine@sha256:" + "c".repeat(64);
const imageTarget = { ...target, Class: "os-pkgs", Target: "alpine (alpine 3.23)" };

function imageReport(
  ArtifactName: string,
  Metadata: object,
  Results: object[] = [imageTarget],
): string {
  return JSON.stringify({
    SchemaVersion: 2,
    ArtifactType: "container_image",
    ArtifactName,
    Metadata,
    Results,
  });
}

it("verifies an explicit full image ID without requiring a repository tag or digest", () => {
  const read = (reportedImageId: string, expectedImageId?: string, reference = imageId) =>
    readTrivyReport(
      imageReport(imageId, { ImageID: reportedImageId }),
      "trivy-image",
      reference,
      "/unused",
      { expectedImageId },
    ).evidence;
  assert.deepEqual(read(imageId), { status: "complete", packageCount: 1, imageId });
  assert.deepEqual(read(imageId, undefined, imageId.slice("sha256:".length)), {
    status: "complete",
    packageCount: 1,
    imageId,
  });
  assert.equal(read(otherImageId).status, "partial");
  assert.equal(read(imageId, otherImageId).status, "partial");
});

it("requires both an independent image ID and the named reference in the native image report", () => {
  const metadata = {
    ImageID: imageId,
    RepoTags: [imageTag],
    RepoDigests: [imageDigest],
  };
  const read = (reference: string) =>
    readTrivyReport(imageReport(reference, metadata), "trivy-image", reference, "/unused", {
      expectedImageId: imageId,
    }).evidence;
  assert.deepEqual(read(imageTag), { status: "complete", packageCount: 1, imageId });
  assert.deepEqual(read(imageDigest), { status: "complete", packageCount: 1, imageId });
  assert.equal(read("alpine:other").status, "partial");
  assert.equal(read("alpine@sha256:" + "b".repeat(64)).status, "partial");
});

it("retains readable image findings when independent image identity is missing or different", () => {
  const finding = {
    VulnerabilityID: "CVE-FIXTURE",
    PkgName: pkg.Name,
    InstalledVersion: pkg.Version,
    Severity: "HIGH",
  };
  const report = imageReport(imageTag, { ImageID: imageId, RepoTags: [imageTag] }, [
    { ...imageTarget, Vulnerabilities: [finding] },
  ]);
  for (const expectedImageId of [undefined, otherImageId]) {
    const result = readTrivyReport(report, "trivy-image", imageTag, "/unused", { expectedImageId });
    assert.equal(
      result.evidence.status === "partial" && result.evidence.reportGap,
      expectedImageId ? "partial" : "missing",
    );
    assert.deepEqual(
      result.findings.map(({ id, level }) => [id, level]),
      [[finding.VulnerabilityID, "error"]],
    );
    assert.equal(result.convertible, true);
  }
});

it("requires coverage of each Terraform module and never counts it as package coverage", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-trivy-terraform-scope-")));
  try {
    mkdirSync(join(root, "infra"));
    writeFileSync(join(root, "main.tf"), "");
    writeFileSync(join(root, "infra/main.tf"), "");
    const row = {
      Class: "config",
      Type: "terraform",
      Target: ".",
      MisconfSummary: { Successes: 1 },
    };
    const file = {
      ...row,
      Target: "main.tf",
      MisconfSummary: { Failures: 1 },
      Misconfigurations: [{ ID: "FAIL", Status: "FAIL", Severity: "HIGH" }],
    };
    const text = JSON.stringify({ ...localReport(root), Results: [row, file] });
    const readConfig = (results: object[], expected: string[]) =>
      readTrivyReport(
        JSON.stringify({ ...localReport(root), Results: results }),
        "trivy-config",
        root,
        root,
        { expectedConfig: expected },
      );
    assert.equal(readConfig([file], ["main.tf"]).evidence.status, "complete");
    // Trivy 0.76 reports a git root as "repository" (kit-research vps-ssh-bruteforce-vs-kit).
    const gitRoot = { ...localReport(root), ArtifactType: "repository", Results: [file] };
    const repository = readTrivyReport(JSON.stringify(gitRoot), "trivy-config", root, root, {
      expectedConfig: ["main.tf"],
    });
    assert.equal(repository.evidence.status, "complete");
    assert.deepEqual(repository.findings, readConfig([file], ["main.tf"]).findings);
    assert.equal(
      readConfig(
        [row, { ...row, Target: "infra", MisconfSummary: { Exceptions: 1 } }],
        ["main.tf", "infra/main.tf"],
      ).evidence.status,
      "partial",
    );
    const config = readTrivyReport(text, "trivy-config", root, root, {
      expectedConfig: ["main.tf"],
    });
    assert.equal(config.findings[0]?.target, "main.tf");
    assert.equal(
      readTrivyReport(text, "trivy-config", root, root, { expectedConfig: ["main.tf"] }).evidence
        .status,
      "complete",
    );
    assert.equal(
      readTrivyReport(text, "trivy-config", root, root, {
        expectedConfig: ["main.tf", "infra/main.tf"],
      }).evidence.status,
      "partial",
    );
    assert.equal(
      readTrivyReport(
        JSON.stringify({ ...localReport(root), Results: [row] }),
        "trivy-fs",
        root,
        root,
      ).evidence.status,
      "not-applicable",
    );
    writeFileSync(join(root, "package-lock.json"), "{}");
    const truncated = JSON.stringify({
      ...localReport(root),
      Results: [target, { ...target, Packages: undefined }],
    });
    assert.equal(readTrivyReport(truncated, "trivy-fs", root, root).evidence.status, "partial");
  } finally {
    await rmTemp(root);
  }
});
