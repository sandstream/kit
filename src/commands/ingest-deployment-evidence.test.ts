import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { afterEach, beforeEach, it } from "node:test";
import { createCliContractFixture } from "../cli-contract.test-support.js";

let fixture: ReturnType<typeof createCliContractFixture>;
beforeEach(() => {
  fixture = createCliContractFixture();
});
afterEach(() => fixture.cleanup());

function report(content: unknown, name = "report.json") {
  writeFileSync(join(fixture.cwd, name), JSON.stringify(content));
  return name;
}

function receiptFixture(executionSuccessful = true) {
  const data = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "fixture-scanner", version: "1.2.3" } },
        invocations: [{ executionSuccessful }],
        results: [{ ruleId: "sample", message: { text: "Example finding" } }],
      },
    ],
  };
  const sha256 = (content: unknown) =>
    createHash("sha256").update(JSON.stringify(content)).digest("hex");
  const context = {
    provider: "fixture-provider",
    account: "fixture-account",
    project: "fixture-project",
    artifact: `git:${"a".repeat(40)}`,
    scanner: { name: "fixture-scanner", version: "1.2.3" },
    scope: { id: "fixture-scope", sha256: "b".repeat(64), count: 1 },
    host: { platform: "darwin", arch: "arm64" },
  };
  const now = Date.now();
  const receipt = {
    schema: "kit-deployment-observation/v1",
    expected: context,
    observation: {
      ...context,
      observedAt: new Date(now - 60_000).toISOString(),
      reportSha256: sha256(data),
    },
    expiresAt: new Date(now + 60_000).toISOString(),
  };
  return {
    context,
    receipt,
    pin: sha256(receipt),
    receiptFile: report(receipt, "observation.json"),
    reportFile: report(data, "report.sarif"),
  };
}

it("binds an independently pinned SARIF observation through the normal command", () => {
  const { reportFile, receiptFile, pin, receipt, context } = receiptFixture();
  const before = fixture.snapshot();
  const result = fixture.run([
    "ingest",
    "sarif",
    reportFile,
    "--deployment-receipt",
    receiptFile,
    `--deployment-receipt-sha256=${pin}`,
    "--json",
  ]);
  assert.equal(result.status, 0, result.stderr);
  const value = JSON.parse(result.stdout);
  assert.equal(value.count, 1);
  assert.deepEqual(value.deploymentEvidence, {
    status: "bound",
    context,
    reportSha256: receipt.observation.reportSha256,
    receiptSha256: pin,
    observedAt: receipt.observation.observedAt,
    expiresAt: receipt.expiresAt,
  });
  assert.match(result.stderr, /Pinned deployment observation matched/);
  assert.deepEqual(fixture.snapshot(), before);
});

it("preserves findings and fails when the requested deployment binding is refused", () => {
  const { reportFile, receiptFile } = receiptFixture();
  const before = fixture.snapshot();
  const unbound = fixture.run(["ingest", "sarif", reportFile, "--json"]);
  const refused = fixture.run([
    "ingest",
    "sarif",
    reportFile,
    `--deployment-receipt=${receiptFile}`,
    "--deployment-receipt-sha256",
    "0".repeat(64),
    "--json",
  ]);
  assert.equal(unbound.status, 0, unbound.stderr);
  assert.equal(refused.status, 1, refused.stderr);
  assert.deepEqual(JSON.parse(refused.stdout), {
    ...JSON.parse(unbound.stdout),
    deploymentEvidence: { status: "unverified", reason: "receipt-digest-mismatch" },
  });
  assert.deepEqual(fixture.snapshot(), before);
});

it("refuses a pinned observation for an incomplete scanner run", () => {
  const { reportFile, receiptFile, pin } = receiptFixture(false);
  const result = fixture.run([
    "ingest",
    "sarif",
    reportFile,
    `--deployment-receipt=${receiptFile}`,
    `--deployment-receipt-sha256=${pin}`,
    "--json",
  ]);
  assert.equal(result.status, 1, result.stderr);
  const value = JSON.parse(result.stdout);
  assert.equal(value.count, 1);
  assert.equal(value.coverage, "partial");
  assert.deepEqual(value.deploymentEvidence, { status: "unverified", reason: "report-incomplete" });
});

it("preserves readable unsupported reports without binding a receipt", () => {
  const { receiptFile, pin } = receiptFixture();
  const file = report({ results: [] });
  const result = fixture.run([
    "ingest",
    "osv",
    file,
    "--deployment-receipt",
    receiptFile,
    "--deployment-receipt-sha256",
    pin,
    "--json",
  ]);
  assert.equal(result.status, 1, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {
    count: 0,
    findings: [],
    deploymentEvidence: { status: "unverified", reason: "unsupported-format" },
  });
});
