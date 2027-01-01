/**
 * Company proof folder overview (Proof step 3b).
 *
 * Reads a synced local folder of signed proof bundles and lists computers, projects,
 * last proof, receipt status, and gaps offline. A missing, stale, or unverifiable
 * receipt is always shown as that — never as ok. Zero server, zero network calls.
 */
import { createPublicKey } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { ed25519Fingerprint, expectedKeyToFingerprint } from "./check-attestation.js";
import { sanitizeDisplayText } from "./display-text.js";
import { CLOCK_SKEW_MS } from "./gate-probe-status.js";
import { identityDir, identityId, verifySignature } from "./identity.js";
import { PROOF_BUNDLE_SCHEMA, type SignedCompanyProofBundle } from "./proof-folder.js";
import { verifyReviewReceipt, type SignedReviewReceipt } from "./review-receipt.js";

const DEFAULT_MAX_AGE_DAYS = 7;

/**
 * The reader's own list of computers to trust, `{ "keys": ["<fingerprint or PEM>"] }`. It lives with
 * the reader and not in the company folder: whoever can write a bundle there could otherwise add
 * their own key beside it and be shown as ok.
 */
export function trustedProofKeysFile(dir?: string): string {
  return join(identityDir(dir), "proof-trusted-keys.json");
}

export type CompanyReceiptStatus = "valid" | "missing" | "stale" | "unverifiable";
export type CompanyEntryStatus = "ok" | "gaps" | "stale" | "missing" | "unverifiable";

export interface CompanyProofEntry {
  file: string;
  machine: string;
  project: string;
  status: CompanyEntryStatus;
  receipt_status: CompanyReceiptStatus;
  last_proof_at: string | null;
  published_at: string | null;
  signer_fingerprint: string | null;
  gaps: string[];
}

export interface CompanyProofOverview {
  company_dir: string;
  generated_at: string;
  max_age_days: number;
  trusted_keys: number;
  /** The reader's list that decided which computers are trusted. */
  trusted_keys_file: string;
  /** The company folder holds a list of its own, which is not used. */
  ignored_folder_list: boolean;
  entries: CompanyProofEntry[];
}

export interface ReadCompanyOverviewOptions {
  expectedKey?: string;
  /** Defaults to the reader's own list (`trustedProofKeysFile`). */
  trustedKeysFile?: string;
  maxAgeDays?: number;
  nowMs?: number;
}

function loadTrustedFingerprints(file: string, expectedKey?: string): Set<string> {
  const fps = new Set<string>();
  const addRaw = (raw: unknown) => {
    if (typeof raw !== "string") return;
    const fp = expectedKeyToFingerprint(raw);
    if (fp) fps.add(fp);
  };
  addRaw(expectedKey);
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as {
      keys?: unknown;
    };
    if (Array.isArray(parsed.keys)) {
      for (const item of parsed.keys) addRaw(item);
    }
  } catch {
    /* absent or unreadable list => zero trusted keys (nothing verifies as ok) */
  }
  return fps;
}

function listBundleFiles(companyDir: string): string[] {
  const machinesDir = join(companyDir, "machines");
  const out: string[] = [];
  let machineDirs: string[];
  try {
    machineDirs = readdirSync(machinesDir).sort();
  } catch {
    return out;
  }
  for (const m of machineDirs) {
    if (m.startsWith(".")) continue;
    const sub = join(machinesDir, m);
    try {
      for (const file of readdirSync(sub).sort()) {
        if (!file.startsWith(".") && file.endsWith(".json")) out.push(join(sub, file));
      }
    } catch {
      /* skip non-directory entries */
    }
  }
  return out;
}

function verifyBundleSignature(
  bundle: SignedCompanyProofBundle,
  trusted: Set<string>,
): { ok: boolean; fingerprint: string | null; reason?: string } {
  if (bundle.schema !== PROOF_BUNDLE_SCHEMA || bundle.sig_alg !== "ed25519") {
    return { ok: false, fingerprint: null, reason: "unsupported bundle schema or algorithm" };
  }
  if (typeof bundle.public_key !== "string" || typeof bundle.signature !== "string") {
    return { ok: false, fingerprint: null, reason: "bundle missing public key or signature" };
  }
  let fp: string;
  try {
    const pub = createPublicKey(bundle.public_key);
    if (pub.asymmetricKeyType !== "ed25519") {
      return { ok: false, fingerprint: null, reason: "bundle key is not Ed25519" };
    }
    fp = ed25519Fingerprint(pub);
    if (bundle.key_id !== identityId(bundle.public_key)) {
      return { ok: false, fingerprint: fp, reason: "bundle key_id does not match public_key" };
    }
  } catch {
    return { ok: false, fingerprint: null, reason: "invalid bundle public key" };
  }
  const { signature, ...body } = bundle;
  if (!verifySignature(JSON.stringify(body), Buffer.from(signature, "base64"), bundle.public_key)) {
    return { ok: false, fingerprint: fp, reason: "bundle signature is invalid" };
  }
  if (trusted.size === 0 || !trusted.has(fp)) {
    return {
      ok: false,
      fingerprint: fp,
      reason: "this computer's key is not in your list of trusted computers",
    };
  }
  return { ok: true, fingerprint: fp };
}

/** What a receipt with a valid signature still does not vouch for. */
function receiptGaps(receipt: SignedReviewReceipt): string[] {
  const gaps: string[] = [];
  if (receipt.run_status !== "completed") gaps.push("the review was interrupted");
  if (receipt.gate_only) gaps.push("only kit's gate ran: the pull request was not reviewed");
  for (const issue of receipt.evidence_issues ?? []) gaps.push(`evidence: ${issue}`);
  // No list means nobody looked, which is not the same as an empty list.
  if (!Array.isArray(receipt.not_checked)) {
    gaps.push("the receipt does not say what was not checked (made by an older kit)");
    return gaps;
  }
  for (const item of receipt.not_checked) gaps.push(`${item.category}: ${item.detail}`);
  return gaps;
}

function evaluateReceipt(
  receipt: SignedReviewReceipt | null | undefined,
  trusted: Set<string>,
  nowMs: number,
  maxAgeMs: number,
): { status: CompanyReceiptStatus; gaps: string[] } {
  if (!receipt) {
    return { status: "missing", gaps: ["PR review receipt is missing"] };
  }
  if (receipt.sig_alg !== "ed25519" || !receipt.public_key) {
    return {
      status: "unverifiable",
      gaps: ["PR review receipt cannot be verified offline (not Ed25519)"],
    };
  }
  let fp: string;
  try {
    fp = ed25519Fingerprint(receipt.public_key);
  } catch {
    return { status: "unverifiable", gaps: ["PR review receipt has an invalid public key"] };
  }
  const pinnedFingerprint = trusted.has(fp) ? fp : null;
  const ver = verifyReviewReceipt(receipt, null, receipt.head, { pinnedFingerprint });
  if (!ver.ok) {
    return { status: "unverifiable", gaps: [`PR review receipt unverifiable: ${ver.reason}`] };
  }
  const createdMs = Date.parse(receipt.created_at);
  // A date ahead of the clock would stay fresh until that day came.
  if (createdMs - nowMs > CLOCK_SKEW_MS) {
    return { status: "unverifiable", gaps: ["PR review receipt is dated in the future"] };
  }
  if (Number.isNaN(createdMs) || nowMs - createdMs > maxAgeMs) {
    return { status: "stale", gaps: ["PR review receipt is stale"] };
  }
  return { status: "valid", gaps: receiptGaps(receipt) };
}

interface GateSummaryState {
  latestMs: number;
  hasFreshProved: boolean;
  gaps: string[];
}

function accumulateGateProof(
  state: GateSummaryState,
  p: SignedCompanyProofBundle["gate_proofs"][number],
  nowMs: number,
  maxAgeMs: number,
): void {
  const at = p.last_proof_at ? Date.parse(p.last_proof_at) : Number.NaN;
  const validTime = !Number.isNaN(at) && at - nowMs <= CLOCK_SKEW_MS;
  if (validTime && at > state.latestMs) state.latestMs = at;
  const agent = `${p.harness}/${p.program}`;
  if (p.status === "did-not-fire") state.gaps.push(`gate did not fire (${agent})`);
  else if (p.status === "never-proved") state.gaps.push(`gate never proved (${agent})`);
  else if (p.works && validTime && nowMs - at <= maxAgeMs) state.hasFreshProved = true;
  else state.gaps.push(`gate proof is stale (${agent})`);
}

function evaluateGateProofs(
  bundle: SignedCompanyProofBundle,
  nowMs: number,
  maxAgeMs: number,
): { lastProofAt: string | null; stale: boolean; gaps: string[] } {
  const proofs = Array.isArray(bundle.gate_proofs) ? bundle.gate_proofs : [];
  const state: GateSummaryState = { latestMs: -1, hasFreshProved: false, gaps: [] };
  for (const p of proofs) accumulateGateProof(state, p, nowMs, maxAgeMs);
  if (!state.hasFreshProved) {
    state.gaps.push(
      state.latestMs >= 0
        ? "gate-fire proof is stale"
        : "no gate-fire proof recorded for this project",
    );
  }
  return {
    lastProofAt: state.latestMs >= 0 ? new Date(state.latestMs).toISOString() : null,
    stale: state.latestMs >= 0 && !state.hasFreshProved,
    gaps: state.gaps,
  };
}

function combineEntryStatus(
  receiptStatus: CompanyReceiptStatus,
  gateStale: boolean,
  gaps: string[],
): CompanyEntryStatus {
  if (receiptStatus === "unverifiable") return "unverifiable";
  if (receiptStatus === "missing") return "missing";
  if (receiptStatus === "stale" || gateStale) return "stale";
  return gaps.length > 0 ? "gaps" : "ok";
}

function readBundle(filePath: string): SignedCompanyProofBundle {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (!parsed || typeof parsed !== "object") throw new Error("bundle is not an object");
  return parsed as SignedCompanyProofBundle;
}

/** One file's entry. A file that cannot be read or judged is listed as that, and stops nothing else. */
function evaluateBundleFile(
  companyDir: string,
  filePath: string,
  trusted: Set<string>,
  nowMs: number,
  maxAgeMs: number,
): CompanyProofEntry {
  const rel = relative(companyDir, filePath).split("\\").join("/");
  try {
    return evaluateBundle(rel, readBundle(filePath), trusted, nowMs, maxAgeMs);
  } catch {
    return {
      file: rel,
      machine: "unknown",
      project: "unknown",
      status: "unverifiable",
      receipt_status: "unverifiable",
      last_proof_at: null,
      published_at: null,
      signer_fingerprint: null,
      gaps: ["bundle JSON is unreadable or corrupt"],
    };
  }
}

function evaluateBundle(
  rel: string,
  bundle: SignedCompanyProofBundle,
  trusted: Set<string>,
  nowMs: number,
  maxAgeMs: number,
): CompanyProofEntry {
  const machine = typeof bundle.machine === "string" ? bundle.machine : "unknown";
  const project = typeof bundle.project === "string" ? bundle.project : "unknown";
  const publishedAt = typeof bundle.published_at === "string" ? bundle.published_at : null;
  const sig = verifyBundleSignature(bundle, trusted);
  if (!sig.ok) {
    return {
      file: rel,
      machine,
      project,
      status: "unverifiable",
      receipt_status: "unverifiable",
      last_proof_at: null,
      published_at: publishedAt,
      signer_fingerprint: sig.fingerprint,
      gaps: [sig.reason ?? "bundle signature failed verification"],
    };
  }
  const receiptEval = evaluateReceipt(bundle.receipt, trusted, nowMs, maxAgeMs);
  const gateEval = evaluateGateProofs(bundle, nowMs, maxAgeMs);
  const gaps = [...receiptEval.gaps, ...gateEval.gaps];
  return {
    file: rel,
    machine,
    project,
    status: combineEntryStatus(receiptEval.status, gateEval.stale, gaps),
    receipt_status: receiptEval.status,
    last_proof_at: gateEval.lastProofAt,
    published_at: publishedAt,
    signer_fingerprint: sig.fingerprint,
    gaps,
  };
}

/** Read the company proof folder offline and build an honest overview across all computers and projects. */
export function readCompanyProofOverview(
  companyDir: string,
  opts: ReadCompanyOverviewOptions = {},
): CompanyProofOverview {
  const dir = resolve(companyDir);
  const nowMs = opts.nowMs ?? Date.now();
  const maxAgeDays =
    opts.maxAgeDays && Number.isFinite(opts.maxAgeDays) && opts.maxAgeDays > 0
      ? opts.maxAgeDays
      : DEFAULT_MAX_AGE_DAYS;
  const maxAgeMs = maxAgeDays * 86_400_000;
  const trustedKeysFile = opts.trustedKeysFile ?? trustedProofKeysFile();
  const trusted = loadTrustedFingerprints(trustedKeysFile, opts.expectedKey);
  const entries = listBundleFiles(dir).map((file) =>
    evaluateBundleFile(dir, file, trusted, nowMs, maxAgeMs),
  );
  return {
    company_dir: dir,
    generated_at: new Date(nowMs).toISOString(),
    max_age_days: maxAgeDays,
    trusted_keys: trusted.size,
    trusted_keys_file: trustedKeysFile,
    ignored_folder_list: existsSync(join(dir, "trusted-keys.json")),
    entries,
  };
}

const BADGE: Record<CompanyEntryStatus, string> = {
  ok: "✓ ok",
  gaps: "! gaps",
  stale: "! stale",
  missing: "✗ missing",
  unverifiable: "✗ unverifiable",
};

/** Format the overview for the terminal. Others write these files, so their text is cleaned first. */
export function formatCompanyProofOverview(overview: CompanyProofOverview): string {
  if (overview.entries.length === 0) {
    return `No proof bundles found in ${overview.company_dir} (trusted keys: ${overview.trusted_keys}).`;
  }
  const lines = [
    `Company proof overview (${overview.entries.length} project(s), ${overview.trusted_keys} trusted key(s), max age ${overview.max_age_days}d):`,
  ];
  for (const e of overview.entries) {
    lines.push(
      `  ${BADGE[e.status]}  ${sanitizeDisplayText(e.machine)} · ${sanitizeDisplayText(e.project)} · receipt: ${e.receipt_status} · last proof: ${e.last_proof_at ?? "never"}`,
    );
    for (const gap of e.gaps) lines.push(`      - ${sanitizeDisplayText(gap)}`);
    if (e.status === "unverifiable" && e.signer_fingerprint) {
      lines.push(`      key: ${e.signer_fingerprint}`);
    }
  }
  lines.push(
    `Trusted computers come from ${overview.trusted_keys_file}. Compare a key with its owner before you add it.`,
  );
  if (overview.ignored_folder_list) {
    lines.push(
      "The folder's own trusted-keys.json is not used: anyone who can write there can change it.",
    );
  }
  return lines.join("\n");
}
