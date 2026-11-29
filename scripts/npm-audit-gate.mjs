#!/usr/bin/env node
// CI form of the npm audit gate: `npm audit --audit-level=high`, except that the time-limited
// exceptions in audit-exceptions.json can cover findings that have no patched version.
// The rules live in src/audit-exceptions.ts (build first). Exit 0 = clean or fully covered.
import { spawnSync } from "node:child_process";
import { localAirGapRefusal } from "../dist/airgap/local-posture.js";
import { auditDecision } from "../dist/audit-exceptions.js";
import {
  npmAuditArgs,
  npmAuditExecution,
  npmAuditGap,
  readNpmAuditReport,
} from "../dist/npm-audit-report.js";
import { readNpmAuditScope, verifyNpmExecutionScope } from "../dist/npm-audit-scope.js";
import { prepareNpmAuditObservation } from "../dist/npm-audit-observation.js";

const root = process.cwd();
const refusal = localAirGapRefusal(root);
if (refusal) {
  console.error(`npm audit coverage unverified: ${refusal}`);
  process.exit(1);
}
const scope = readNpmAuditScope(root);
if ("status" in scope) {
  console.error(`npm audit coverage unverified: ${scope.reason}`);
  process.exit(1);
}
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const invocation = prepareNpmAuditObservation();
const run = spawnSync(npm, npmAuditArgs("high"), {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
  timeout: 300_000,
  shell: process.platform === "win32",
  env: invocation.env,
});

const execution = npmAuditExecution(run);
const report = readNpmAuditReport(execution.stdout);
const gap =
  npmAuditGap(report, execution, "high") ??
  verifyNpmExecutionScope(root, scope, report.inventory, execution, invocation.nonce).gap;
const { critical, high } = report.metadata.vulnerabilities;
const counts = `${critical} critical, ${high} high vulnerabilities`;
if (gap) {
  console.error(`npm audit coverage unverified: ${gap.reason}`);
  if (high + critical > 0) console.error(`npm audit reported: ${counts}`);
  process.exit(1);
}

if (high + critical === 0) {
  console.log("npm audit: no high or critical vulnerabilities");
  process.exit(0);
}

const { covered, note } = await auditDecision(root, report);
if (covered) {
  console.log(`npm audit: ${counts}, all covered by a time-limited exception (${note})`);
  process.exit(0);
}
console.error(`npm audit failed: ${counts}${note ? `; ${note}` : ""}`);
console.error("Run `npm audit` for the list.");
process.exit(1);
