/** Signed evidence for one pull request head. This module has no GitHub or file side effects. */
import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual } from "node:crypto";
import { ed25519Fingerprint, expectedKeyToFingerprint } from "./check-attestation.js";
import { identityId, loadOrCreateIdentity, signWithIdentity, verifySignature } from "./identity.js";
import type { ProtectedClass } from "./review-protected-paths.js";
import type { NotCheckedItem } from "./review-receipt-not-checked.js";
import { hideHomePaths } from "./utils/home-paths.js";

export interface ReviewReceiptInput {
  repo: string;
  pr: number;
  localHead: string;
  remoteHead: string;
  baseBranch: string;
  baseHead: string;
  policyBranch: string;
  policyHead: string;
  runId?: string;
  runStatus?: "completed" | "interrupted";
  createdAt: string;
  gate: { command: string; exitCode: number; stdout: string; stderr: string; failures?: string[] };
  checks: { name: string; status: string; conclusion: string; url: string }[];
  threads: {
    id: string;
    path: string;
    line: number | null;
    resolved: boolean;
    resolvedBy: string | null;
    comments: { url: string; body: string }[];
  }[];
  changedPaths: string[];
  protectedPaths: { path: string; classes: ProtectedClass[] }[];
  notChecked?: NotCheckedItem[];
}

export interface ReviewReceipt {
  schema: "kit-pr-review-receipt/v3";
  run_id: string;
  run_status: "completed" | "interrupted";
  gate_only?: boolean;
  interruption_review?: string;
  interruption_disposition?: "risk-accepted";
  resolves_run_id?: string;
  repo: string;
  pr: number;
  head: string;
  base_branch: string;
  base_head: string;
  policy_branch: string;
  policy_head: string;
  created_at: string;
  gate: { command: string; exit_code: number; output_sha256: string; failures?: string[] };
  checks: { name: string; status: string; conclusion: string; url: string }[];
  review_threads: {
    id: string;
    path: string;
    line: number | null;
    status: "open" | "resolved";
    resolved_by: string | null;
    comments: { url: string; body_sha256: string }[];
  }[];
  changed_paths: string[];
  protected_paths: { path: string; classes: ProtectedClass[] }[];
  evidence_issues: string[];
  /** Fact-based list of what was not checked (or could not be observed). Included in signature. */
  not_checked?: NotCheckedItem[];
}

export type ReviewReceiptSigAlg = "hmac-sha256" | "ed25519";

export interface SignedReviewReceipt extends ReviewReceipt {
  sig_alg: ReviewReceiptSigAlg;
  signature: string;
  /** SPKI PEM public key when signed with an asymmetric key (included in signed bytes). */
  public_key?: string;
  /** Identity id (`kid_...`) when signed with an identity (included in signed bytes). */
  key_id?: string;
}

export interface VerifyReviewReceiptOptions {
  allowLegacy?: boolean;
  /** Expected Ed25519 public key (SPKI PEM or SHA-256 fingerprint hex). */
  expectedKey?: string;
  /** Pinned Ed25519 fingerprint from check-attestation's pin file. */
  pinnedFingerprint?: string | null;
}

export interface VerifyReviewReceiptResult {
  ok: boolean;
  status?: "ok" | "unverified-authenticity" | "failed";
  sig_alg?: string;
  fingerprint?: string;
  reason: string;
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function validateReceiptInput(input: ReviewReceiptInput): void {
  if (!/^[a-f0-9]{40}$/.test(input.localHead) || input.localHead !== input.remoteHead) {
    throw new Error("pull request head does not match the local commit");
  }
  if (
    !input.baseBranch.trim() ||
    !/^[a-f0-9]{40}$/.test(input.baseHead) ||
    !input.policyBranch.trim() ||
    !/^[a-f0-9]{40}$/.test(input.policyHead)
  ) {
    throw new Error("invalid pull request base");
  }
  if (!/^[^/\s]+\/[^/\s]+$/.test(input.repo) || !Number.isSafeInteger(input.pr) || input.pr < 1) {
    throw new Error("invalid pull request identity");
  }
}

function receiptEvidenceIssues(input: ReviewReceiptInput): string[] {
  const evidenceIssues: string[] = [];
  if (input.gate.exitCode !== 0) evidenceIssues.push("local review failed");
  if (input.checks.length === 0) evidenceIssues.push("no CI checks were returned");
  for (const check of input.checks) {
    if (!["SUCCESS", "NEUTRAL", "SKIPPED"].includes(check.conclusion)) {
      evidenceIssues.push(`CI check is not complete and successful: ${check.name}`);
    }
  }
  if (input.threads.some((thread) => !thread.resolved)) {
    evidenceIssues.push("unresolved GitHub review threads exist");
  }
  return evidenceIssues;
}

/** The receipt is shared, and a tool's own message can name the home folder it ran in. */
function withoutHomePaths(item: NotCheckedItem): NotCheckedItem {
  return {
    ...item,
    subject: hideHomePaths(item.subject),
    detail: hideHomePaths(item.detail),
  };
}

export function buildReviewReceipt(input: ReviewReceiptInput): ReviewReceipt {
  validateReceiptInput(input);
  const runId = input.runId ?? randomBytes(16).toString("hex");
  if (!/^[a-f0-9]{32}$/.test(runId)) throw new Error("invalid review run identity");
  return {
    schema: "kit-pr-review-receipt/v3",
    run_id: runId,
    run_status: input.runStatus ?? "completed",
    repo: input.repo,
    pr: input.pr,
    head: input.localHead,
    base_branch: input.baseBranch,
    base_head: input.baseHead,
    policy_branch: input.policyBranch,
    policy_head: input.policyHead,
    created_at: input.createdAt,
    gate: {
      command: input.gate.command,
      exit_code: input.gate.exitCode,
      output_sha256: sha256(
        JSON.stringify({ stdout: input.gate.stdout, stderr: input.gate.stderr }),
      ),
      failures: (input.gate.failures ?? []).map((text) => hideHomePaths(text)),
    },
    checks: input.checks.map((check) => ({ ...check })),
    review_threads: input.threads.map((thread) => ({
      id: thread.id,
      path: thread.path,
      line: thread.line,
      status: thread.resolved ? "resolved" : "open",
      resolved_by: thread.resolvedBy,
      comments: thread.comments.map((comment) => ({
        url: comment.url,
        body_sha256: sha256(comment.body),
      })),
    })),
    changed_paths: [...input.changedPaths],
    protected_paths: input.protectedPaths.map((entry) => ({
      path: entry.path,
      classes: [...entry.classes],
    })),
    evidence_issues: receiptEvidenceIssues(input),
    ...(input.notChecked !== undefined
      ? { not_checked: input.notChecked.map(withoutHomePaths) }
      : {}),
  };
}

export function signReviewReceipt(receipt: ReviewReceipt, key: Buffer): SignedReviewReceipt {
  const body = { ...receipt, sig_alg: "hmac-sha256" as const };
  const signature = createHmac("sha256", key).update(JSON.stringify(body)).digest("base64");
  return { ...body, signature };
}

/**
 * Sign a review receipt with kit's Ed25519 identity. `sig_alg`, `public_key` and `key_id` are
 * inside the signed JSON bytes so neither algorithm nor key can be swapped later (ready for ML-DSA).
 */
export function signReviewReceiptEd25519(
  receipt: ReviewReceipt,
  options: { identityDir?: string } = {},
): SignedReviewReceipt {
  const { identity } = loadOrCreateIdentity(options.identityDir);
  const body = {
    ...receipt,
    sig_alg: "ed25519" as const,
    public_key: identity.publicKey,
    key_id: identity.id,
  };
  const signature = signWithIdentity(JSON.stringify(body), options.identityDir).toString("base64");
  return { ...body, signature };
}

function validReceiptBase(receipt: SignedReviewReceipt): boolean {
  return (
    typeof receipt.base_branch === "string" &&
    !!receipt.base_branch.trim() &&
    typeof receipt.base_head === "string" &&
    /^[a-f0-9]{40}$/.test(receipt.base_head) &&
    typeof receipt.policy_branch === "string" &&
    !!receipt.policy_branch.trim() &&
    typeof receipt.policy_head === "string" &&
    /^[a-f0-9]{40}$/.test(receipt.policy_head)
  );
}

function validReceiptSchema(receipt: SignedReviewReceipt, allowLegacy: boolean): boolean {
  const schema = receipt.schema as string;
  const sigAlg = receipt.sig_alg as string;
  return (
    (schema === "kit-pr-review-receipt/v3" ||
      schema === "kit-pr-review-receipt/v2" ||
      (schema === "kit-pr-review-receipt/v1" && allowLegacy)) &&
    (sigAlg === "hmac-sha256" || sigAlg === "ed25519")
  );
}

function validReceiptRun(receipt: SignedReviewReceipt): boolean {
  return (
    typeof receipt.run_id === "string" &&
    /^[a-f0-9]{32}$/.test(receipt.run_id) &&
    (receipt.run_status === "completed" || receipt.run_status === "interrupted")
  );
}

function edFail(reason: string, fingerprint?: string): VerifyReviewReceiptResult {
  return {
    ok: false,
    status: "failed",
    sig_alg: "ed25519",
    ...(fingerprint ? { fingerprint } : {}),
    reason,
  };
}

function parseEd25519ReceiptKey(
  receipt: SignedReviewReceipt,
): { publicKey: string; fingerprint: string } | VerifyReviewReceiptResult {
  if (typeof receipt.public_key !== "string" || !receipt.public_key.trim()) {
    return edFail("missing Ed25519 public key in receipt");
  }
  try {
    const pub = createPublicKey(receipt.public_key);
    if (pub.asymmetricKeyType !== "ed25519") return edFail("receipt public key is not Ed25519");
    const fingerprint = ed25519Fingerprint(pub);
    if (receipt.key_id !== undefined && receipt.key_id !== identityId(receipt.public_key)) {
      return edFail("receipt key_id does not match public_key", fingerprint);
    }
    return { publicKey: receipt.public_key, fingerprint };
  } catch {
    return edFail("invalid Ed25519 public key in receipt");
  }
}

function verifyEd25519Pin(
  fingerprint: string,
  options: VerifyReviewReceiptOptions,
): VerifyReviewReceiptResult {
  const expectedFp = options.expectedKey
    ? expectedKeyToFingerprint(options.expectedKey)
    : (options.pinnedFingerprint ?? null);
  if (options.expectedKey && !expectedFp) {
    return edFail(
      "could not parse expected --key (need an SPKI PEM or fingerprint hex)",
      fingerprint,
    );
  }
  if (!expectedFp) {
    return {
      ok: false,
      status: "unverified-authenticity",
      sig_alg: "ed25519",
      fingerprint,
      reason:
        "Ed25519 signature is valid but signer key is unpinned (unverified); pass --key or --pin to verify authenticity",
    };
  }
  if (expectedFp !== fingerprint) {
    return edFail(
      `Ed25519 key ${fingerprint.slice(0, 16)}… does not match expected/pinned key ${expectedFp.slice(0, 16)}…`,
      fingerprint,
    );
  }
  return {
    ok: true,
    status: "ok",
    sig_alg: "ed25519",
    fingerprint,
    reason: "receipt Ed25519 signature and head match pinned/expected key",
  };
}

function verifyEd25519Receipt(
  receipt: SignedReviewReceipt,
  body: Omit<SignedReviewReceipt, "signature">,
  signature: unknown,
  options: VerifyReviewReceiptOptions,
): VerifyReviewReceiptResult {
  const parsed = parseEd25519ReceiptKey(receipt);
  if ("ok" in parsed) return parsed;
  if (typeof signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) {
    return edFail("receipt signature is invalid", parsed.fingerprint);
  }
  if (!verifySignature(JSON.stringify(body), Buffer.from(signature, "base64"), parsed.publicKey)) {
    return edFail("receipt signature is invalid", parsed.fingerprint);
  }
  return verifyEd25519Pin(parsed.fingerprint, options);
}

function verifyHmacReceipt(
  body: Omit<SignedReviewReceipt, "signature">,
  signature: unknown,
  key: Buffer | null,
): VerifyReviewReceiptResult {
  if (!key) {
    return {
      ok: false,
      status: "failed",
      sig_alg: "hmac-sha256",
      reason: "review receipt signing key is unavailable",
    };
  }
  if (typeof signature !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(signature)) {
    return {
      ok: false,
      status: "failed",
      sig_alg: "hmac-sha256",
      reason: "receipt signature is invalid",
    };
  }
  const actual = Buffer.from(signature, "base64");
  const expected = createHmac("sha256", key).update(JSON.stringify(body)).digest();
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    return {
      ok: false,
      status: "failed",
      sig_alg: "hmac-sha256",
      reason: "receipt signature is invalid",
    };
  }
  return {
    ok: true,
    status: "ok",
    sig_alg: "hmac-sha256",
    reason: "receipt signature and head match",
  };
}

export function verifyReviewReceipt(
  receipt: SignedReviewReceipt,
  key: Buffer | null,
  expectedHead: string,
  options: VerifyReviewReceiptOptions = {},
): VerifyReviewReceiptResult {
  if (typeof receipt !== "object" || receipt === null) {
    return { ok: false, status: "failed", reason: "invalid review receipt" };
  }
  const schema = receipt.schema as string;
  const legacy = schema === "kit-pr-review-receipt/v1";
  if (!validReceiptSchema(receipt, !!options.allowLegacy)) {
    return {
      ok: false,
      status: "failed",
      sig_alg: typeof receipt.sig_alg === "string" ? receipt.sig_alg : undefined,
      reason: "unsupported receipt schema or signature algorithm",
    };
  }
  if (receipt.head !== expectedHead) {
    return {
      ok: false,
      status: "failed",
      sig_alg: receipt.sig_alg,
      reason: "receipt head is stale",
    };
  }
  if (schema === "kit-pr-review-receipt/v3" && !validReceiptRun(receipt)) {
    return {
      ok: false,
      status: "failed",
      sig_alg: receipt.sig_alg,
      reason: "receipt run identity is missing or invalid",
    };
  }
  if (!legacy && !validReceiptBase(receipt)) {
    return {
      ok: false,
      status: "failed",
      sig_alg: receipt.sig_alg,
      reason: "receipt base is missing or invalid",
    };
  }
  const { signature, ...body } = receipt;
  // No silent fallback: Ed25519 receipts never fall back to HMAC and vice versa.
  if (receipt.sig_alg === "ed25519") {
    return verifyEd25519Receipt(receipt, body, signature, options);
  }
  return verifyHmacReceipt(body, signature, key);
}
