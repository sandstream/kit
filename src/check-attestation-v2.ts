/**
 * Receipt v2 provenance helpers and audit-chain append for `kit check --attest`.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { appendAuditEventDirect, repoIdentity } from "./audit.js";
import type { Attestation, AttestationSummary } from "./check-attestation.js";

export interface AttestationScanner {
  id: string;
  status: string;
  version?: string;
  db_id?: string;
}

export function canonicalScanner(s: AttestationScanner): AttestationScanner {
  return {
    id: s.id,
    status: s.status,
    ...(s.version !== undefined ? { version: s.version } : {}),
    ...(s.db_id !== undefined ? { db_id: s.db_id } : {}),
  };
}

/** Deterministic SHA-256 digest over check results, scanner provenance, and scope. Pure. */
export function computeResultsDigest(input: {
  overallOk: boolean;
  results: AttestationSummary;
  scannersRan: readonly AttestationScanner[];
  scope?: readonly string[] | null;
}): string {
  const body = {
    overall_ok: input.overallOk,
    results: {
      passed: input.results.passed,
      failed: input.results.failed,
      warnings: input.results.warnings,
      skipped: input.results.skipped,
    },
    scanners_ran: input.scannersRan.map(canonicalScanner),
    ...(input.scope ? { scope: [...input.scope] } : {}),
  };
  return `sha256:${createHash("sha256").update(JSON.stringify(body), "utf-8").digest("hex")}`;
}

export function v2DigestMismatch(att: Attestation): string | null {
  if (att.schema !== "kit-check-attestation/v2") return null;
  const expected = computeResultsDigest({
    overallOk: att.overall_ok,
    results: att.results,
    scannersRan: att.scanners_ran,
    scope: att.scope,
  });
  return att.results_digest === expected
    ? null
    : "v2 results_digest does not match receipt results";
}

export function resolveAttestationGitContext(cwd: string): { repo?: string; commit?: string } {
  const repo = repoIdentity(cwd);
  let commit: string | undefined;
  try {
    const out = execFileSync(
      "git",
      ["-C", cwd, "-c", "core.fsmonitor=false", "rev-parse", "HEAD"],
      {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 2_000,
      },
    ).trim();
    if (/^[0-9a-f]{40}$/i.test(out)) commit = out;
  } catch {
    /* non-git cwd */
  }
  return { repo, commit };
}

export async function appendAttestationAudit(att: Attestation, cwd: string): Promise<void> {
  if (process.env.KIT_ATTEST_NO_AUDIT === "1") return;
  try {
    await appendAuditEventDirect(
      {
        agent_id: "kit-check",
        operation: `check-attestation:${att.command}`,
        environment: "local",
        success: att.overall_ok,
        metadata: {
          schema: att.schema,
          sig_alg: att.sig_alg,
          overall_ok: att.overall_ok,
          results: att.results,
          ...(att.commit ? { commit: att.commit } : {}),
          ...(att.results_digest ? { results_digest: att.results_digest } : {}),
        },
      },
      { cwd },
    );
  } catch {
    /* audit append is fail-soft and never blocks check attestation */
  }
}
