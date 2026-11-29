import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import {
  DEPLOYMENT_RECEIPT_MAX_BYTES,
  DEPLOYMENT_REPORT_MAX_BYTES,
  verifyDeploymentEvidence,
  type DeploymentEvidence,
} from "./deployment-evidence.js";

type Context = Extract<DeploymentEvidence, { status: "bound" }>["context"];

const expected: Context = {
  provider: "fixture-cloud",
  account: "fixture-account",
  project: "fixture-project",
  artifact: "git:" + "a".repeat(40),
  scanner: { name: "fixture-scanner", version: "1.2.3" },
  scope: { id: "fixture-scope", sha256: "b".repeat(64), count: 2 },
  host: { platform: "linux", arch: "arm64" },
};
const observedAt = "2026-11-28T08:00:00.000Z";
const expiresAt = "2026-11-28T09:00:00.000Z";
const now = Date.parse("2026-11-28T08:30:00.000Z");
const run = {
  tool: { driver: expected.scanner },
  invocations: [{ executionSuccessful: true }],
  results: [],
};

const json = (value: unknown): Buffer => Buffer.from(JSON.stringify(value));
const sha256 = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const sarif = (runs: unknown[]): Buffer => json({ version: "2.1.0", runs });
const report = sarif([run]);

function receiptFor(bytes: Uint8Array = report, context: Context = expected) {
  return {
    schema: "kit-deployment-observation/v1",
    expected: context,
    observation: { ...context, observedAt, reportSha256: sha256(bytes) },
    expiresAt,
  };
}

function verify(
  receipt: Uint8Array = json(receiptFor()),
  bytes: Uint8Array = report,
  at = now,
  pin = sha256(receipt),
): DeploymentEvidence {
  return verifyDeploymentEvidence({ report: bytes, receipt, receiptSha256: pin, now: at });
}

describe("deployment evidence binding", () => {
  it("binds unchanged raw bytes to the independently pinned context", () => {
    const observation = receiptFor();
    const { provider, ...reordered } = observation.observation;
    const receipt = json({ ...observation, observation: { ...reordered, provider } });
    assert.deepEqual(verify(receipt), {
      status: "bound",
      receiptSha256: sha256(receipt),
      reportSha256: sha256(report),
      context: expected,
      observedAt,
      expiresAt,
    });
  });

  it("accepts a full SHA-256 Git ID and a full OCI digest", () => {
    const subjects: Context[] = [
      { ...expected, artifact: "git:" + "c".repeat(64), host: { platform: "win32", arch: "x64" } },
      {
        ...expected,
        artifact: "oci:sha256:" + "d".repeat(64),
        host: { platform: "darwin", arch: "arm64" },
      },
    ];
    for (const subject of subjects) {
      const result = verify(json(receiptFor(report, subject)));
      assert.ok(result.status === "bound");
      assert.deepEqual(result.context, subject);
    }
  });

  it("detects whitespace-only changes in either pinned byte sequence", () => {
    const receipt = json(receiptFor());
    const changedReceipt = Buffer.concat([receipt, Buffer.from("\n")]);
    assert.deepEqual(verify(changedReceipt, report, now, sha256(receipt)), {
      status: "unverified",
      reason: "receipt-digest-mismatch",
    });
    const changedReport = Buffer.concat([report, Buffer.from("\n")]);
    assert.deepEqual(verify(receipt, changedReport), {
      status: "unverified",
      reason: "report-digest-mismatch",
    });
  });

  it("requires equality of each expected and observed context field", () => {
    const fixture = receiptFor();
    const mismatches = [
      { provider: "other-provider" },
      { account: "other-account" },
      { project: "other-project" },
      { artifact: "git:" + "d".repeat(40) },
      { scanner: { ...expected.scanner, version: "2.0.0" } },
      { scope: { ...expected.scope, count: 3 } },
      { host: { ...expected.host, arch: "x64" } },
    ];
    for (const mismatch of mismatches) {
      const receipt = json({ ...fixture, observation: { ...fixture.observation, ...mismatch } });
      assert.deepEqual(verify(receipt), { status: "unverified", reason: "context-mismatch" });
    }
  });
});

it("requires every run to contain its inline results", () => {
  const inputs = [
    sarif([{ ...run, results: undefined }]),
    sarif([
      {
        ...run,
        externalPropertyFileReferences: { results: [{ location: { uri: "extra.sarif" } }] },
      },
    ]),
    json({ version: "2.1.0", runs: [run], inlineExternalProperties: [{ results: [] }] }),
  ];
  for (const input of inputs) {
    assert.deepEqual(verify(json(receiptFor(input)), input), {
      status: "unverified",
      reason: "report-incomplete",
    });
  }
});

describe("deployment evidence refusal", () => {
  it("refuses unsupported hosts even when the expected and observed context match", () => {
    const fixture = receiptFor();
    for (const host of [
      { platform: "freebsd", arch: "arm64" },
      { platform: "linux", arch: "ia32" },
    ]) {
      const receipt = json({
        ...fixture,
        expected: { ...expected, host },
        observation: { ...fixture.observation, host },
      });
      assert.deepEqual(verify(receipt), { status: "unverified", reason: "unsupported-host" });
    }
  });

  it("refuses missing, ambiguous or invalid receipt metadata", () => {
    const fixture = receiptFor();
    for (const context of [
      { ...expected, account: undefined },
      { ...expected, project: " " },
      { ...expected, artifact: "git:abcdef" },
      { ...expected, scope: { ...expected.scope, count: 0 } },
      { ...expected, host: { ...expected.host, unexpected: true } },
    ]) {
      const receipt = json({ ...fixture, expected: context });
      assert.deepEqual(verify(receipt), { status: "unverified", reason: "invalid-receipt" });
    }
    const duplicateKeys = json(fixture)
      .toString("utf8")
      .replace(
        '"provider":"fixture-cloud"',
        '"provider":"fixture-cloud","\\u0070rovider":"fixture-cloud"',
      );
    for (const receipt of [Buffer.from(duplicateKeys), Buffer.from([0xff]), Buffer.alloc(0)]) {
      assert.deepEqual(verify(receipt), { status: "unverified", reason: "invalid-receipt" });
    }
  });

  it("checks time boundaries and refuses an invalid observation interval", () => {
    const receipt = json(receiptFor());
    assert.equal(verify(receipt, report, Date.parse(observedAt)).status, "bound");
    assert.deepEqual(verify(receipt, report, Date.parse(observedAt) - 1), {
      status: "unverified",
      reason: "observation-future",
    });
    assert.deepEqual(verify(receipt, report, Date.parse(expiresAt)), {
      status: "unverified",
      reason: "expired-receipt",
    });
    for (const bytes of [
      json({ ...receiptFor(), expiresAt: observedAt }),
      json({ ...receiptFor(), expiresAt: "2026-11-28T09:00:00Z" }),
    ]) {
      assert.deepEqual(verify(bytes), { status: "unverified", reason: "invalid-receipt" });
    }
    assert.deepEqual(verify(receipt, report, Number.NaN), {
      status: "unverified",
      reason: "invalid-receipt",
    });
  });

  it("refuses receipt and report inputs above their byte budgets", () => {
    const oversizedReceipt = new Uint8Array(DEPLOYMENT_RECEIPT_MAX_BYTES + 1);
    assert.deepEqual(verify(oversizedReceipt, report, now, "a".repeat(64)), {
      status: "unverified",
      reason: "invalid-receipt",
    });
    const oversizedReport = new Uint8Array(DEPLOYMENT_REPORT_MAX_BYTES + 1);
    assert.deepEqual(verify(json(receiptFor()), oversizedReport), {
      status: "unverified",
      reason: "report-incomplete",
    });
  });
});

describe("deployment evidence SARIF binding", () => {
  it("requires every SARIF run to name the pinned scanner and version", () => {
    for (const tool of [
      { driver: { name: "another-scanner", version: expected.scanner.version } },
      { driver: { name: expected.scanner.name, version: "2.0.0" } },
      { driver: { name: expected.scanner.name } },
    ]) {
      const bytes = sarif([run, { ...run, tool }]);
      assert.deepEqual(verify(json(receiptFor(bytes)), bytes), {
        status: "unverified",
        reason: "scanner-mismatch",
      });
    }
    const allMatching = sarif([run, run]);
    assert.equal(verify(json(receiptFor(allMatching)), allMatching).status, "bound");
  });

  it("requires every invocation in every run to have succeeded explicitly", () => {
    for (const invocations of [
      undefined,
      [],
      [{}],
      [{ executionSuccessful: "true" }],
      [{ executionSuccessful: true }, { executionSuccessful: false }],
    ]) {
      const bytes = sarif([run, { ...run, invocations }]);
      assert.deepEqual(verify(json(receiptFor(bytes)), bytes), {
        status: "unverified",
        reason: "report-incomplete",
      });
    }
  });

  it("refuses ambiguous report JSON, missing runs and unsupported SARIF versions", () => {
    const duplicateKeys = Buffer.from('{"version":"2.1.0","\\u0076ersion":"2.1.0","runs":[]}');
    for (const bytes of [duplicateKeys, Buffer.from([0xff]), sarif([])]) {
      assert.deepEqual(verify(json(receiptFor(bytes)), bytes), {
        status: "unverified",
        reason: "report-incomplete",
      });
    }
    const otherVersion = json({ version: "2.0.0", runs: [run] });
    assert.deepEqual(verify(json(receiptFor(otherVersion)), otherVersion), {
      status: "unverified",
      reason: "unsupported-format",
    });
  });
});
