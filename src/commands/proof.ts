/**
 * `kit proof` — company shared proof folder (Proof steps 3a and 3b).
 *
 *   kit proof publish --dir <folder> [--receipt <path>] [--json]
 *   kit proof overview --dir <folder> [--key <pem|fp|file>] [--max-age-days <n>] [--json]
 *
 * Zero server, zero network calls; the company syncs the folder itself.
 */
import { isReadOnlyMode, refuseWrite } from "../read-only-mode.js";
import { publishProofBundle, resolveProofKeyArg } from "../proof-folder.js";
import {
  formatCompanyProofOverview,
  readCompanyProofOverview,
  trustedProofKeysFile,
} from "../proof-overview.js";
import { getKitVersionSync } from "../update-check.js";
import { flagValue, hasFlag } from "../utils/flags.js";

function resolveCompanyDir(argv: string[]): string | null {
  const fromFlag = flagValue(argv, "--dir")?.trim();
  if (fromFlag) return fromFlag;
  const fromEnv = process.env.KIT_PROOF_DIR?.trim();
  return fromEnv || null;
}

async function runPublish(argv: string[], json: boolean): Promise<boolean> {
  const companyDir = resolveCompanyDir(argv);
  if (!companyDir) {
    console.error("✗ Provide --dir <folder> or set KIT_PROOF_DIR");
    return false;
  }
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("proof-publish", {}, { cwd: process.cwd() });
    console.error(refusal.reason);
    return false;
  }
  try {
    const res = publishProofBundle({
      companyDir,
      cwd: process.cwd(),
      identityDir: process.env.KIT_IDENTITY_DIR || process.env.KIT_AUDIT_ANCHOR_DIR || undefined,
      receiptFile: flagValue(argv, "--receipt"),
      kitVersion: getKitVersionSync(),
    });
    if (json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `✓ Published proof bundle for ${res.project} (${res.machine}) → ${res.path} (receipt: ${res.has_receipt ? "included" : "none"}, gate proofs: ${res.gate_proof_count})`,
      );
    }
    return true;
  } catch (err) {
    console.error(`✗ ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
}

function runOverview(argv: string[], json: boolean): boolean {
  const companyDir = resolveCompanyDir(argv);
  if (!companyDir) {
    console.error("✗ Provide --dir <folder> or set KIT_PROOF_DIR");
    return false;
  }
  const rawMaxAge = flagValue(argv, "--max-age-days");
  const maxAgeDays = rawMaxAge !== undefined ? Number(rawMaxAge) : undefined;
  const overview = readCompanyProofOverview(companyDir, {
    expectedKey: resolveProofKeyArg(flagValue(argv, "--key")),
    trustedKeysFile: trustedProofKeysFile(
      process.env.KIT_IDENTITY_DIR || process.env.KIT_AUDIT_ANCHOR_DIR || undefined,
    ),
    maxAgeDays,
  });
  console.log(json ? JSON.stringify(overview, null, 2) : formatCompanyProofOverview(overview));
  return true;
}

export async function cmdProof(): Promise<boolean> {
  const sub = process.argv[3];
  const json = hasFlag(process.argv, "--json");
  if (sub === "publish") return runPublish(process.argv, json);
  if (!sub || sub.startsWith("-") || sub === "overview") return runOverview(process.argv, json);
  console.error(`Unknown proof subcommand: ${sub} (use publish or overview)`);
  return false;
}
