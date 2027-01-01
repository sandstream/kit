/**
 * Company proof folder export (Proof step 3a).
 *
 * Writes sanitized, Ed25519-signed proof bundles (PR review receipt + gate-fire proof summary)
 * into a local folder the company owns and syncs itself. Zero server, zero network calls,
 * no secrets, no raw command text, no local home paths.
 */
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, join, resolve } from "node:path";
import type { HarnessEnv } from "./claude-config-home.js";
import { ed25519Fingerprint } from "./check-attestation.js";
import { defaultGateProofPath, readGateProbeRecords } from "./gate-probe.js";
import { buildGateProofOverview, type GateProofStaleReason } from "./gate-probe-status.js";
import { loadOrCreateIdentity, signWithIdentity } from "./identity.js";
import { readReceipt } from "./review-receipt-history-io.js";
import { REVIEW_RECEIPT_FILE } from "./review-receipt-worktree.js";
import type { SignedReviewReceipt } from "./review-receipt.js";
import { namesHomePath } from "./utils/home-paths.js";
import { redactSecrets } from "./utils/redactSecrets.js";

export const PROOF_BUNDLE_SCHEMA = "kit-company-proof-bundle/v1";
const ALLOWED_GATE_CMD_RE = /^kit\s+review(\s+--[a-z0-9-]+)*$/;
const PROBE_CODE_RE = /\bkp_[0-9a-f]{32}\b/;

export interface SanitizedGateProof {
  harness: string;
  program: string;
  status: "proved" | "stale" | "did-not-fire" | "never-proved";
  works: boolean;
  last_proof_at: string | null;
  kit_version: string | null;
  stale_reasons: GateProofStaleReason[];
}

export interface CompanyProofBundleBody {
  schema: typeof PROOF_BUNDLE_SCHEMA;
  machine: string;
  project: string;
  published_at: string;
  kit_version: string;
  gate_proofs: SanitizedGateProof[];
  receipt: SignedReviewReceipt | null;
  sig_alg: "ed25519";
  public_key: string;
  key_id: string;
}

export interface SignedCompanyProofBundle extends CompanyProofBundleBody {
  signature: string;
}

export interface PublishProofOptions {
  companyDir: string;
  cwd?: string;
  home?: string;
  env?: HarnessEnv;
  identityDir?: string;
  proofFile?: string;
  receiptFile?: string;
  kitVersion?: string;
  machineName?: string;
  nowMs?: number;
}

export interface PublishProofResult {
  ok: true;
  path: string;
  machine: string;
  project: string;
  fingerprint: string;
  has_receipt: boolean;
  gate_proof_count: number;
}

function safeSlug(raw: string, fallback: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return clean || fallback;
}

function readOptionalReceipt(cwd: string, receiptFile?: string): SignedReviewReceipt | null {
  const abs = resolve(cwd, receiptFile ?? REVIEW_RECEIPT_FILE);
  let text: string | null;
  try {
    text = readReceipt(abs);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  if (text === null) throw new Error("review receipt is too large to publish");
  return JSON.parse(text) as SignedReviewReceipt;
}

function assertSafeReceipt(receipt: SignedReviewReceipt, home?: string): void {
  const cmd = receipt.gate?.command ?? "";
  if (!ALLOWED_GATE_CMD_RE.test(cmd)) {
    throw new Error("refusing to publish receipt with unexpected gate command text");
  }
  // The receipt is signed, so its text cannot be changed here without breaking the signature.
  if (namesHomePath(receipt, home)) {
    throw new Error(
      "refusing to publish a receipt that names a home folder; make a new one with `kit review --receipt`",
    );
  }
  for (const failure of receipt.gate?.failures ?? []) {
    if (redactSecrets(failure) !== failure) {
      throw new Error("refusing to publish receipt containing a detected secret");
    }
  }
}

function assertNoLeakedSecretsOrCodes(body: CompanyProofBundleBody): void {
  const withoutPubKeys = JSON.stringify({
    ...body,
    public_key: "",
    receipt: body.receipt ? { ...body.receipt, public_key: "" } : null,
  });
  if (redactSecrets(withoutPubKeys) !== withoutPubKeys) {
    throw new Error("refusing to publish proof bundle containing a detected secret");
  }
  if (PROBE_CODE_RE.test(withoutPubKeys)) {
    throw new Error("refusing to publish proof bundle containing a one-time probe code");
  }
}

function loadSanitizedGateProofs(
  cwd: string,
  opts: PublishProofOptions,
  kitVersion: string,
  nowMs: number,
): SanitizedGateProof[] {
  const env = opts.env ?? process.env;
  const home = opts.home ?? homedir();
  const file = opts.proofFile ?? defaultGateProofPath(home, env);
  const overview = buildGateProofOverview(readGateProbeRecords(file), {
    cwd,
    home,
    env,
    currentKitVersion: kitVersion,
    nowMs,
  });
  return overview.entries
    .filter((e) => e.folder === overview.current_folder)
    .map((e) => ({
      harness: e.harness,
      program: e.program,
      status: e.status,
      works: e.works,
      last_proof_at: e.last_proof_at,
      kit_version: e.kit_version,
      stale_reasons: [...e.stale_reasons],
    }));
}

/**
 * Write beside the bundle and rename over it. Others can write to this folder: a link planted at the
 * bundle's name is replaced instead of followed, and a reader never sees half a file.
 */
function replaceBundle(path: string, text: string): void {
  const temp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(temp, text, { encoding: "utf8", flag: "wx" });
    renameSync(temp, path);
  } catch (err) {
    rmSync(temp, { force: true });
    throw err;
  }
}

/** Sanitize, sign with Ed25519, and write a proof bundle to the company folder. */
export function publishProofBundle(opts: PublishProofOptions): PublishProofResult {
  const companyDir = resolve(opts.companyDir);
  const cwd = resolve(opts.cwd ?? process.cwd());
  const nowMs = opts.nowMs ?? Date.now();
  const kitVersion = opts.kitVersion ?? "unknown";
  const receipt = readOptionalReceipt(cwd, opts.receiptFile);
  if (receipt) assertSafeReceipt(receipt, opts.home);

  const { identity } = loadOrCreateIdentity(opts.identityDir);
  const fp = ed25519Fingerprint(identity.publicKey);
  const machineLabel = safeSlug(opts.machineName ?? hostname(), "machine");
  const machine = `${machineLabel}:${fp.slice(0, 12)}`;
  const project = receipt?.repo || safeSlug(basename(cwd), "project");
  const gateProofs = loadSanitizedGateProofs(cwd, opts, kitVersion, nowMs);

  const body: CompanyProofBundleBody = {
    schema: PROOF_BUNDLE_SCHEMA,
    machine,
    project,
    published_at: new Date(nowMs).toISOString(),
    kit_version: kitVersion,
    gate_proofs: gateProofs,
    receipt,
    sig_alg: "ed25519",
    public_key: identity.publicKey,
    key_id: identity.id,
  };
  assertNoLeakedSecretsOrCodes(body);

  const signature = signWithIdentity(JSON.stringify(body), opts.identityDir).toString("base64");
  const signed: SignedCompanyProofBundle = { ...body, signature };

  const projectSlug = `${safeSlug(project.replace(/\//g, "-"), "project")}-${createHash("sha256")
    .update(project)
    .digest("hex")
    .slice(0, 8)}`;
  const outDir = join(companyDir, "machines", safeSlug(machine.replace(/:/g, "-"), "machine"));
  mkdirSync(outDir, { recursive: true });
  const outPath = join(outDir, `${projectSlug}.json`);
  replaceBundle(outPath, JSON.stringify(signed, null, 2) + "\n");

  return {
    ok: true,
    path: outPath,
    machine,
    project,
    fingerprint: fp,
    has_receipt: receipt !== null,
    gate_proof_count: gateProofs.length,
  };
}

/** Read a PEM or fingerprint file if it exists, otherwise return the raw string. */
export function resolveProofKeyArg(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("BEGIN PUBLIC KEY")) return trimmed;
  try {
    const content = readFileSync(trimmed, "utf8").trim();
    if (content.startsWith("{")) {
      const parsed = JSON.parse(content) as { publicKey?: unknown };
      if (typeof parsed.publicKey === "string") return parsed.publicKey;
    }
    return content;
  } catch {
    return trimmed;
  }
}
