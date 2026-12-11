import assert from "node:assert/strict";
import { it } from "node:test";
import { socketReport } from "./commands/scan.test-support.js";
import { settleScanner } from "./scan-result.js";

function settle(report: object, exitCode: number) {
  return settleScanner(
    { id: "socket", bin: "socket", args: ["ci"], format: "sarif", exitGate: true },
    { ok: exitCode === 0, exitCode, stdout: JSON.stringify(report) },
  );
}

it("keeps structured evidence for each Socket CI policy alert under partial coverage", () => {
  const report = socketReport(false);
  const alert = {
    policy: "error",
    type: "fixturePolicy",
    url: "https://example.invalid/alert",
    manifest: ["fixture.json"],
  };
  const alerts = { npm: { "fixture-dependency": { "1.0.0": alert, "2.0.0": alert } } };
  const { run, findings } = settle({ ...report, data: { ...report.data, alerts } }, 1);
  assert.equal(run.status, "partial");
  assert.equal(run.findings, 1);
  const [finding] = findings ?? [];
  assert.equal(finding?.status, "fail");
  assert.equal(finding?.hasFindings, true);
  assert.deepEqual(
    finding?.findingSources,
    ["1.0.0", "2.0.0"].map((version) => ({
      severity: "high",
      package: { ecosystem: "npm", name: "fixture-dependency", version },
      evidence: { status: "missing", reported: [{ pattern: "fixturePolicy" }] },
    })),
  );
});

it("preserves a reported error while excluding unsafe Socket alert labels", () => {
  const report = socketReport(true);
  const alerts = {
    npm: {
      "unsafe\npackage": { "1.0.0": { policy: "error", type: "unsafe\nlabel" } },
    },
  };
  const { run, findings } = settle({ ...report, data: { ...report.data, alerts } }, 0);
  assert.equal(run.status, "error");
  assert.equal(findings?.[0]?.status, "fail");
  assert.deepEqual(findings?.[0]?.findingSources, [
    {
      severity: "high",
      evidence: { status: "missing", reported: [{ pattern: "Socket CI: policy=error" }] },
    },
  ]);
});

it("retains the unhealthy policy flag when package details are missing", () => {
  const report = socketReport(false);
  const { run, findings } = settle({ ...report, data: { ...report.data, alerts: {} } }, 1);
  assert.equal(run.status, "error");
  assert.equal(findings?.[0]?.status, "fail");
  assert.deepEqual(findings?.[0]?.findingSources, [
    {
      severity: "high",
      evidence: { status: "missing", reported: [{ pattern: "Socket CI: healthy=false" }] },
    },
  ]);
});

it("leaves clean and failed Socket CI invocations without policy sources", () => {
  const clean = settle(socketReport(true), 0);
  assert.equal(clean.run.status, "partial");
  assert.deepEqual(clean.findings, []);
  const refused = settle({ ok: false, data: { code: 401 } }, 1);
  assert.equal(refused.run.status, "error");
  assert.equal(refused.findings?.[0]?.didNotRun, true);
  assert.equal(refused.findings?.[0]?.hasFindings, undefined);
  assert.equal(refused.findings?.[0]?.findingSources, undefined);
});
