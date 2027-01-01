/**
 * `kit gate-test` — prove that the person's active agent harness actually runs `gate-bash`.
 *
 *   kit gate-test [issue] [--ttl <sec>] [--json]  Mint a one-time code and print the test command.
 *   kit gate-test fire <code>                     Harmless probe: gate-bash ALWAYS refuses it; if
 *                                                 this executes, the gate did NOT fire (exits 1).
 *   kit gate-test verify <code> [--json]          Check recorded refusal for an unexpired code.
 *   kit gate-test status [--json]                 Overview per agent & program (fresh vs stale).
 */
import {
  defaultGateProofPath,
  GATE_PROBE_CODE_RE,
  issueGateProbe,
  readGateProbeRecords,
  recordGateProbeDidNotFire,
  verifyAndConsumeGateProof,
} from "../gate-probe.js";
import { buildGateProofOverview, formatGateProofOverview } from "../gate-probe-status.js";
import { isReadOnlyMode } from "../read-only-mode.js";
import { getKitVersionSync } from "../update-check.js";
import { flagValue, hasFlag } from "../utils/flags.js";

function parseTtl(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function runIssue(json: boolean): boolean {
  const issued = issueGateProbe({
    cwd: process.cwd(),
    kitVersion: getKitVersionSync(),
    ttlSec: parseTtl(flagValue(process.argv, "--ttl")),
  });
  if (json) {
    console.log(JSON.stringify(issued, null, 2));
  } else {
    console.log(`Run this harmless command in your agent session:\n  ${issued.command}`);
    console.log(`Then verify with:\n  kit gate-test verify ${issued.code}`);
    console.log(`Expires at ${issued.expires_at}`);
  }
  return true;
}

function runFire(code: string | undefined): boolean {
  const safeCode = code && GATE_PROBE_CODE_RE.test(code) ? code : "unknown";
  if (!isReadOnlyMode()) {
    recordGateProbeDidNotFire(safeCode, {
      cwd: process.cwd(),
      kitVersion: getKitVersionSync(),
    });
  }
  console.error(
    `The gate did NOT fire: \`kit gate-test fire ${safeCode}\` ran instead of being refused by gate-bash.`,
  );
  console.error("No package was installed and no network request was made.");
  return false;
}

function runVerify(code: string | undefined, json: boolean): boolean {
  const result = verifyAndConsumeGateProof(code ?? "");
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.ok && result.refusal) {
    const r = result.refusal;
    console.log(
      `✓ Gate fired (${r.harness}) at ${r.timestamp} · folder: ${r.folder} · config: ${r.config_folder || "unknown"} · kit ${r.kit_version}`,
    );
  } else {
    console.error(`✗ Not proved (${result.status}): ${result.reason}`);
  }
  return result.ok;
}

function runStatus(json: boolean): boolean {
  const overview = buildGateProofOverview(readGateProbeRecords(defaultGateProofPath()), {
    cwd: process.cwd(),
    currentKitVersion: getKitVersionSync(),
  });
  console.log(json ? JSON.stringify(overview, null, 2) : formatGateProofOverview(overview));
  return true;
}

export async function cmdGateTest(): Promise<boolean> {
  const sub = process.argv[3];
  const json = hasFlag(process.argv, "--json");
  if (!sub || sub.startsWith("-") || sub === "issue") return runIssue(json);
  if (sub === "fire") return runFire(process.argv[4]);
  if (sub === "verify") return runVerify(process.argv[4], json);
  if (sub === "status") return runStatus(json);
  console.error(
    `Unknown gate-test subcommand: ${sub} (use issue, fire <code>, verify <code>, or status)`,
  );
  return false;
}
