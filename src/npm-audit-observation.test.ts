import assert from "node:assert/strict";
import { realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { auditFixture } from "./audit-concurrency.test-support.js";
import { npmAuditInventoryDigest, npmAuditJsonDigest } from "./npm-audit-identity.js";
import { prepareNpmAuditObservation, verifyNpmAuditObservation } from "./npm-audit-observation.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const nonce = "1".repeat(32);
const inventory = npmAuditInventoryDigest([["node_modules/demo", "demo", "1.0.0"]]);
const report = { auditReportVersion: 2, vulnerabilities: {} };

function fixture(t: TestContext) {
  const { project } = auditFixture(t);
  const lock = join(project, "package-lock.json");
  writeFileSync(lock, "{}");
  const receipt = {
    report: npmAuditJsonDigest(report),
    lock: npmAuditJsonDigest(realpathSync(lock)),
    inventory,
    state: "complete",
  };
  return { project, lock, receipt };
}

function receiptLine(receipt: unknown, token = nonce): string {
  return `KIT_NPM_AUDIT_OBSERVATION ${token} ${JSON.stringify(receipt)}`;
}

function result(stderr: string, stdout = JSON.stringify(report, null, 2)): ExecResult {
  return { stdout, stderr, exitCode: 0, ok: true };
}

it("loads the built worker with an invocation-specific nonce while preserving ordinary options", () => {
  const env = { NODE_OPTIONS: "--no-warnings", npm_config_workspace: "app" };
  const first = prepareNpmAuditObservation(env);
  const second = prepareNpmAuditObservation(env);
  assert.match(first.nonce, /^[a-f0-9]{32}$/);
  assert.notEqual(first.nonce, second.nonce);
  assert.equal(first.env.KIT_NPM_AUDIT_OBSERVATION, first.nonce);
  assert.match(
    first.env.NODE_OPTIONS ?? "",
    /^--no-warnings --import=file:.*npm-audit-observer\.js$/,
  );
  assert.equal(first.env.npm_config_workspace, env.npm_config_workspace);
  assert.deepEqual(env, { NODE_OPTIONS: "--no-warnings", npm_config_workspace: "app" });
});

it("passes the observer under the environment key Node actually reads", () => {
  const env = { Node_Options: "--no-warnings" };
  const invocation = prepareNpmAuditObservation(env);
  const expected =
    process.platform === "win32" ? /^--no-warnings --import=file:/ : /^--import=file:/;
  assert.match(invocation.env.NODE_OPTIONS ?? "", expected);
  assert.equal(env.Node_Options, "--no-warnings");
});

it("does not add an observer beside other Node modules loaded at startup", () => {
  for (const options of [
    "--require=custom.cjs",
    "-r custom.cjs",
    "--import=file:///custom.js",
    "--experimental-loader custom.mjs",
    '"--require" node:assert',
    "-rnode:assert",
  ]) {
    const env = { NODE_OPTIONS: options };
    assert.deepEqual(prepareNpmAuditObservation(env).env, env);
  }
});

function npmAuditObservationGap(...args: Parameters<typeof verifyNpmAuditObservation>) {
  return verifyNpmAuditObservation(...args).gap;
}

it("binds one complete receipt to its invocation, report, lockfile and package inventory", (t) => {
  const { project, lock, receipt } = fixture(t);
  const output = result(`ordinary npm diagnostic\r\n${receiptLine(receipt)}\r\n`);
  const verified = verifyNpmAuditObservation(output, nonce, lock, inventory);
  assert.equal(verified.gap, undefined);
  assert.equal(verified.inventoryMatches, true);

  const moved = join(project, "npm-shrinkwrap.json");
  writeFileSync(moved, "{}");
  const changedReport = result(output.stderr, JSON.stringify({ ...report, changed: true }));
  const differentInventory = npmAuditInventoryDigest([["node_modules/demo", "demo", "2.0.0"]]);
  const wrongInventory = verifyNpmAuditObservation(output, nonce, lock, differentInventory);
  assert.equal(wrongInventory.bound, true);
  assert.equal(wrongInventory.inventoryMatches, false);
  const wrongPath = verifyNpmAuditObservation(output, nonce, moved, inventory);
  assert.equal(wrongPath.bound, false);
  assert.equal(wrongPath.inventoryMatches, false);
  for (const gap of [
    npmAuditObservationGap(output, "2".repeat(32), lock, inventory),
    npmAuditObservationGap(output, nonce, moved, inventory),
    npmAuditObservationGap(output, nonce, lock, differentInventory),
    npmAuditObservationGap(changedReport, nonce, lock, inventory),
  ]) {
    assert.equal(gap?.status, "partial");
  }
});

it("keeps offline, filtered and unknown coverage partial", (t) => {
  const { lock, receipt } = fixture(t);
  for (const [state, reason] of [
    ["offline", /offline/],
    ["filtered", /skipped part/],
    ["unverified", /did not verify/],
    ["unsupported-state", /did not verify/],
  ] as const) {
    const gap = npmAuditObservationGap(
      result(receiptLine({ ...receipt, state })),
      nonce,
      lock,
      inventory,
    );
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", reason);
  }
});

it("rejects absent, malformed or multiple receipts for the same invocation", (t) => {
  const { lock, receipt } = fixture(t);
  const complete = receiptLine(receipt);
  const offline = receiptLine({ ...receipt, state: "offline" });
  const malformed = `KIT_NPM_AUDIT_OBSERVATION ${nonce} {`;
  for (const stderr of [
    "",
    malformed,
    `${complete}\n${complete}`,
    `${offline}\n${complete}`,
    `${complete}\n${malformed}`,
  ]) {
    const gap = npmAuditObservationGap(result(stderr), nonce, lock, inventory);
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", /did not verify/);
  }
});
