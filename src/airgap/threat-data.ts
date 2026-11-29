/**
 * Verified offline threat-data bundle.
 *
 * In a no-egress enclave the scanners' vulnerability DBs (and the bumblebee
 * catalog) must be synced in from a connected host. The risk: stale or
 * *tampered* threat data silently degrades every downstream verdict. This module
 * gives that transfer a trust chain that is FULLY OFFLINE-VERIFIABLE (no Fulcio /
 * Rekor / network):
 *
 *   1. The bundle ships a `manifest.json` listing each artifact + its SHA-256,
 *      plus a detached `manifest.json.sig` — an Ed25519 signature over the
 *      manifest bytes, produced on the connected host with a key the enclave
 *      trusts out-of-band (configured via KIT_THREAT_DATA_PUBKEY).
 *   2. kit verifies the signature over the manifest, then SHA-256s every listed
 *      artifact against the manifest. Any failure → fail-closed (the whole
 *      bundle is rejected; `kit scan --airgap` refuses rather than scan against
 *      unverified data).
 *   3. Each artifact may declare an `env` var; on success kit points the scanner
 *      at the verified file (e.g. `GRYPE_DB_CACHE_DIR`). The bundle author
 *      declares the wiring, so kit hard-codes no scanner-version specifics.
 *
 * Read bounded metadata and hash regular artifact files in fixed-size blocks.
 */
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { ScannerReportGap } from "../check-scanner-evidence.js";
import { isRecord, isTimestamp } from "../exploit-intel-evidence.js";
import { readRegularFileDigest, RegularFileDigestError } from "../regular-file-digest.js";

const MIB = 1024 * 1024;
const MAX_MANIFEST_BYTES = MIB;
const MAX_SIGNATURE_BYTES = 1024;
const MAX_KEY_BYTES = 64 * 1024;
const MAX_ARTIFACT_BYTES = 16 * 1024 * MIB;
const MAX_BUNDLE_ARTIFACT_BYTES = 64 * 1024 * MIB;

export interface ThreatArtifact {
  /** Path of the artifact relative to the bundle dir. */
  path: string;
  /** Lowercase hex SHA-256 of the artifact's bytes. */
  sha256: string;
  /** Optional: env var to set to the artifact's absolute path so a scanner finds it. */
  env?: string;
}

export interface ThreatManifest {
  /** Bundle schema version. */
  version: number;
  /** ISO-8601 build time. Required when the scan enforces a maximum age. */
  created?: string;
  artifacts: ThreatArtifact[];
}

/** Parse + shape-validate a manifest. Throws on anything malformed (fail-closed). */
export function parseManifest(json: string): ThreatManifest {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    throw new Error("threat-data manifest is not valid JSON");
  }
  if (!isRecord(obj)) throw new Error("manifest: expected an object");
  const m = obj as Partial<ThreatManifest>;
  if (!Number.isSafeInteger(m.version)) throw new Error("manifest: missing integer `version`");
  if (m.version !== 1)
    throw new UnsupportedManifestVersion(`manifest: unsupported version ${m.version}`);
  if (m.created !== undefined && !isTimestamp(m.created)) {
    throw new Error("manifest: `created` must be a valid ISO-8601 timestamp");
  }
  if (!Array.isArray(m.artifacts) || m.artifacts.length === 0) {
    throw new Error("manifest: `artifacts` must be a non-empty array");
  }
  m.artifacts.forEach(validateThreatArtifact);
  return m as ThreatManifest;
}

function validateThreatArtifact(a: ThreatArtifact, i: number): void {
  if (!a || typeof a.path !== "string" || !a.path) {
    throw new Error(`manifest: artifact[${i}] missing \`path\``);
  }
  if (typeof a.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(a.sha256)) {
    throw new Error(`manifest: artifact[${i}] (${a.path}) has no valid sha256`);
  }
  if (a.env !== undefined && (typeof a.env !== "string" || !/^[A-Z_][A-Z0-9_]*$/.test(a.env))) {
    throw new Error(`manifest: artifact[${i}] (${a.path}) has an invalid env var name`);
  }
  if (a.path.includes("..") || /^[\\/]|:/.test(a.path) || a.path.includes("\0")) {
    throw new Error(`manifest: artifact[${i}] path escapes the bundle: ${a.path}`);
  }
}

class UnsupportedManifestVersion extends Error {}

/** Verify a detached Ed25519 signature over the manifest bytes. Never throws. */
function verifyManifestSignature(
  manifestBytes: Buffer,
  signature: Buffer,
  publicKeyPem: string,
): boolean {
  try {
    const key = createPublicKey(publicKeyPem);
    return key.asymmetricKeyType === "ed25519" && cryptoVerify(null, manifestBytes, key, signature);
  } catch {
    return false;
  }
}

type ThreatDataStatus = ScannerReportGap | "stale";
export type VerifyResult =
  | { ok: true; env: Record<string, string>; artifacts: number }
  | { ok: false; status: ThreatDataStatus; reason: string };

class ThreatDataError extends Error {
  constructor(
    readonly status: ThreatDataStatus,
    reason: string,
  ) {
    super(reason);
  }
}

const digestErrors = {
  "source-changed": ["partial", "changed during verification"],
  "input-limit": ["unsupported", "exceeds the supported size limit"],
  "unsupported-file": ["unsupported", "is not a regular file"],
} as const;

function readError(error: unknown, label: string, observed = false): ThreatDataError {
  if (error instanceof RegularFileDigestError) {
    const [status, detail] = digestErrors[error.code];
    return new ThreatDataError(status, `${label} ${detail}`);
  }
  const code = (error as NodeJS.ErrnoException).code;
  if (observed && (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP"))
    return new ThreatDataError("partial", `${label} changed during verification`);
  if (code === "ENOENT") return new ThreatDataError("missing", `${label} not found`);
  if (code === "ENOTDIR" || code === "ELOOP")
    return new ThreatDataError("unsupported", `${label} has an unsupported path`);
  return new ThreatDataError("unavailable", `${label} cannot be read`);
}

function resolveInput(path: string, label: string): string {
  try {
    return realpathSync(path);
  } catch (error) {
    throw readError(error, label);
  }
}

function observeInput(path: string, label: string) {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    throw readError(error, label);
  }
}

function digestInput(
  path: string,
  label: string,
  maxBytes: number,
  consume?: (chunk: Buffer) => void,
) {
  const observed = observeInput(path, label);
  try {
    return readRegularFileDigest(path, observed, maxBytes, consume);
  } catch (error) {
    throw readError(error, label, true);
  }
}

function readMetadata(path: string, label: string, maxBytes: number): Buffer {
  const chunks: Buffer[] = [];
  digestInput(path, label, maxBytes, (chunk) => chunks.push(Buffer.from(chunk)));
  return Buffer.concat(chunks);
}

function readPublicKey(ref: string): string {
  if (ref.startsWith("-----BEGIN ")) {
    if (Buffer.byteLength(ref) > MAX_KEY_BYTES)
      throw new ThreatDataError("unsupported", "public key exceeds the supported size limit");
    return ref;
  }
  return readMetadata(resolveInput(ref, "public key"), "public key", MAX_KEY_BYTES).toString(
    "utf8",
  );
}

function readManifest(root: string, publicKeyPem: string): ThreatManifest {
  const bytes = readMetadata(join(root, "manifest.json"), "manifest.json", MAX_MANIFEST_BYTES);
  const encoded = readMetadata(
    join(root, "manifest.json.sig"),
    "manifest.json.sig",
    MAX_SIGNATURE_BYTES,
  );
  const signature = Buffer.from(encoded.toString("utf8").trim(), "base64");
  if (!verifyManifestSignature(bytes, signature, publicKeyPem))
    throw new ThreatDataError(
      "malformed",
      "manifest signature does not verify against the trusted key",
    );
  try {
    return parseManifest(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch (error) {
    const status = error instanceof UnsupportedManifestVersion ? "unsupported" : "malformed";
    throw new ThreatDataError(status, (error as Error).message);
  }
}

function resolveArtifact(root: string, name: string, label: string): string {
  const source = resolve(root, name);
  const parent = resolveInput(dirname(source), label);
  const offset = relative(root, parent);
  if (offset === ".." || offset.startsWith(".." + sep) || isAbsolute(offset))
    throw new ThreatDataError("malformed", `${label} escapes the bundle`);
  return join(parent, basename(source));
}

function verifyArtifacts(root: string, artifacts: ThreatArtifact[]): Record<string, string> {
  const env: Record<string, string> = {};
  let remaining = MAX_BUNDLE_ARTIFACT_BYTES;
  for (const a of artifacts) {
    const label = `artifact ${a.path}`;
    const path = resolveArtifact(root, a.path, label);
    const { size, sha256 } = digestInput(path, label, Math.min(remaining, MAX_ARTIFACT_BYTES));
    if (sha256 !== a.sha256.toLowerCase())
      throw new ThreatDataError("malformed", `artifact tampered (sha256 mismatch): ${a.path}`);
    remaining -= size;
    if (a.env) env[a.env] = path;
  }
  return env;
}

/** Verify signed metadata and every named artifact before offering scanner env wiring. */
export function verifyThreatData(
  dir: string,
  publicKeyRef: string,
  maxAgeDays?: number,
): VerifyResult {
  try {
    const root = resolveInput(dir, "bundle directory");
    if (!observeInput(root, "bundle directory").isDirectory())
      throw new ThreatDataError("unsupported", "bundle directory is not a directory");
    const manifest = readManifest(root, readPublicKey(publicKeyRef));
    const freshness = checkFreshness(manifest.created, maxAgeDays);
    if (freshness) return freshness;
    const env = verifyArtifacts(root, manifest.artifacts);
    return { ok: true, env, artifacts: manifest.artifacts.length };
  } catch (error) {
    if (error instanceof ThreatDataError)
      return { ok: false, status: error.status, reason: error.message };
    return { ok: false, status: "unavailable", reason: "bundle could not be verified" };
  }
}

function checkFreshness(created: string | undefined, maxAgeDays: number | undefined) {
  if (!created) {
    return maxAgeDays === undefined
      ? undefined
      : ({
          ok: false,
          status: "missing",
          reason: "manifest: freshness policy requires `created`",
        } as const);
  }
  const ageMs = Date.now() - Date.parse(created);
  if (ageMs < 0) {
    return {
      ok: false,
      status: "malformed",
      reason: "manifest: `created` is in the future",
    } as const;
  }
  if (maxAgeDays !== undefined && ageMs > maxAgeDays * 86_400_000) {
    return {
      ok: false,
      status: "stale",
      reason: `bundle is older than ${maxAgeDays} day(s)`,
    } as const;
  }
}
