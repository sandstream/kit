/** Verify a local signed review receipt against current PR evidence. */
import { resolve } from "node:path";
import { tryReadProtectedAuditAnchorKey } from "./audit-anchor.js";
import { pinEd25519Fingerprint, readPinnedEd25519Fingerprint } from "./check-attestation.js";
import { assertPrRefsUnchanged, readPrRefs } from "./review-protected-paths-github.js";
import {
  defaultReadCommand,
  gitHead,
  prEvidence,
  type ReadCommand,
} from "./review-receipt-evidence.js";
import { readReceipt, readFailedReviewSummary } from "./review-receipt-history-io.js";
import { assertReviewReadStamp, reviewReadStamp } from "./review-receipt-transaction.js";
import { cleanReviewWorktree, REVIEW_RECEIPT_FILE } from "./review-receipt-worktree.js";
import {
  verifyReviewReceipt,
  type SignedReviewReceipt,
  type VerifyReviewReceiptResult,
} from "./review-receipt.js";

export interface VerifyReceiptFileOptions {
  /** Verify offline using only the public key / pinned fingerprint and local git HEAD (no `gh`). */
  offline?: boolean;
  /** Expected Ed25519 public key (SPKI PEM or SHA-256 fingerprint hex). */
  expectedKey?: string;
  /** Pin the receipt's Ed25519 fingerprint on first use after signature verification. */
  pin?: boolean;
  /** Override directory for Ed25519 pin lookup (default KIT_IDENTITY_DIR / KIT_AUDIT_ANCHOR_DIR / ~/.kit). */
  keyDir?: string;
}

function resolveKeyDir(override?: string): string | undefined {
  return override || process.env.KIT_IDENTITY_DIR || process.env.KIT_AUDIT_ANCHOR_DIR || undefined;
}

async function verifyReceiptHistory(
  root: string,
  receipt: SignedReviewReceipt,
): Promise<string | null> {
  try {
    const history = await readFailedReviewSummary(root, receipt.head, receipt.gate.command);
    const unresolved = history.unresolved.filter(
      (item) => item.repo === receipt.repo && item.pr === receipt.pr,
    );
    if (unresolved.length > 0) {
      const identities = unresolved.map((item) => item.run_id + " (" + item.head + ")").join(", ");
      return `unresolved interrupted reviews: ${identities}; inspect and record a risk assessment`;
    }
    if (receipt.gate.exit_code !== 0 && !history.signatures.includes(receipt.signature)) {
      return "failed review is missing from signed history";
    }
    return null;
  } catch (error) {
    return `review history cannot be verified: ${error instanceof Error ? error.message : String(error)}`;
  }
}

async function verifyReceiptSignature(
  receipt: SignedReviewReceipt,
  head: string,
  options: VerifyReceiptFileOptions,
): Promise<VerifyReviewReceiptResult> {
  if ((receipt.sig_alg as string) === "ed25519") {
    const dir = resolveKeyDir(options.keyDir);
    const pinnedFingerprint = await readPinnedEd25519Fingerprint(dir);
    let result = verifyReviewReceipt(receipt, null, head, {
      expectedKey: options.expectedKey,
      pinnedFingerprint,
    });
    if (options.pin && result.status === "unverified-authenticity" && result.fingerprint) {
      await pinEd25519Fingerprint(result.fingerprint, dir);
      result = verifyReviewReceipt(receipt, null, head, { pinnedFingerprint: result.fingerprint });
    }
    return result;
  }
  if ((receipt.sig_alg as string) === "hmac-sha256") {
    const key = await tryReadProtectedAuditAnchorKey();
    if (!key) {
      return {
        ok: false,
        status: "failed",
        sig_alg: "hmac-sha256",
        reason: "review receipt signing key is unavailable",
      };
    }
    return verifyReviewReceipt(receipt, key, head);
  }
  return verifyReviewReceipt(receipt, null, head);
}

function verifyOnlinePrEvidence(
  root: string,
  receipt: SignedReviewReceipt,
  run: ReadCommand,
): string | null {
  const pr = prEvidence(root, run);
  const repoResponse = JSON.parse(run("gh", ["repo", "view", "--json", "nameWithOwner"], root)) as {
    nameWithOwner?: unknown;
  };
  if (
    receipt.repo !== repoResponse.nameWithOwner ||
    receipt.pr !== pr.number ||
    receipt.head !== pr.head
  ) {
    return "review receipt does not match the current pull request";
  }
  const refs = readPrRefs(root, receipt.repo, receipt.pr, run);
  if (
    refs.head !== receipt.head ||
    refs.baseName !== receipt.base_branch ||
    refs.base !== receipt.base_head ||
    refs.defaultName !== receipt.policy_branch ||
    refs.defaultHead !== receipt.policy_head
  ) {
    return "review receipt does not match the current PR base or head";
  }
  assertPrRefsUnchanged(refs, root, receipt.repo, run);
  return null;
}

export async function verifyReviewReceiptFile(
  cwd: string,
  file = REVIEW_RECEIPT_FILE,
  run: ReadCommand = defaultReadCommand,
  options: VerifyReceiptFileOptions = {},
): Promise<VerifyReviewReceiptResult & { receipt?: SignedReviewReceipt }> {
  const root = resolve(run("git", ["rev-parse", "--show-toplevel"], cwd).trim());
  const stamp = reviewReadStamp(root, run);
  cleanReviewWorktree(root, run);
  const json = readReceipt(resolve(root, file));
  if (json === null) return { ok: false, reason: "review receipt is too large" };
  const receipt = JSON.parse(json) as SignedReviewReceipt;
  const head = gitHead(root, run);
  const signature = await verifyReceiptSignature(receipt, head, options);
  if (!signature.ok) return signature;
  if (receipt.run_status === "interrupted") {
    return { ok: false, reason: "review was interrupted; run a new review" };
  }
  if (receipt.gate_only) {
    return { ok: false, reason: "local gate result lacks current PR evidence; run a new review" };
  }
  const historyError = await verifyReceiptHistory(root, receipt);
  if (historyError) return { ok: false, reason: historyError };
  if (!options.offline) {
    const onlineError = verifyOnlinePrEvidence(root, receipt, run);
    if (onlineError) return { ok: false, reason: onlineError };
  }
  assertReviewReadStamp(root, run, stamp);
  return { ...signature, receipt };
}
