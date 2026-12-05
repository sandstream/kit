/**
 * kit — provenance of a local model file from the sidecars next to it.
 *
 * A `<file>.sha256` is provenance only when it names the file's real SHA-256: kit streams the file
 * through stdlib `crypto` and compares. A sidecar that names another hash, several hashes, or none
 * is a failure, not a pass. A `<file>.sig` is reported as present and NOT verified: kit holds no key
 * for it here, and a signature nobody checked proves nothing (an empty `.sig` used to count).
 * `kit triage release <file> --minisign-key|--cosign-key` is the command that verifies one.
 */
import { createHash } from "node:crypto";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { basename } from "node:path";
import { hashesFor } from "./release-sources.js";

export interface ModelProvenance {
  /** The `.sha256` sidecar matched the file's own hash. */
  verified: boolean;
  /** Why the `.sha256` sidecar did not match, when there is one that did not. */
  checksumMismatch?: string;
  /** A `.sig` sidecar exists. It is never verified here. */
  signaturePresent: boolean;
}

/** A checksum file is a few lines; anything larger is not one. */
const MAX_SIDECAR_BYTES = 64 * 1024;

async function sha256File(path: string): Promise<string> {
  const h = createHash("sha256");
  for await (const chunk of createReadStream(path)) h.update(chunk as Buffer);
  return h.digest("hex");
}

async function checkSha256Sidecar(path: string, sidecar: string): Promise<ModelProvenance> {
  const signaturePresent = existsSync(`${path}.sig`);
  const name = basename(sidecar);
  let text: string;
  try {
    if (!statSync(path).isFile()) {
      return {
        verified: false,
        signaturePresent,
        checksumMismatch: `${name} sits next to something that is not a file`,
      };
    }
    if (statSync(sidecar).size > MAX_SIDECAR_BYTES) {
      return {
        verified: false,
        signaturePresent,
        checksumMismatch: `${name} is larger than a checksum file`,
      };
    }
    text = readFileSync(sidecar, "utf8");
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `could not read the file or ${name}: ${why}`,
    };
  }
  const hashes = hashesFor(text, basename(path), true);
  if (hashes.length === 0) {
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `${name} names no SHA-256 for ${basename(path)}`,
    };
  }
  if (hashes.length > 1) {
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `${name} names ${hashes.length} different hashes`,
    };
  }
  let actual: string;
  try {
    actual = await sha256File(path);
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `could not hash ${basename(path)}: ${why}`,
    };
  }
  return actual === hashes[0]
    ? { verified: true, signaturePresent }
    : {
        verified: false,
        signaturePresent,
        checksumMismatch: `the file is ${actual}; ${name} says ${hashes[0]}`,
      };
}

/** Read the sidecars next to `path`. No sidecar means unverified, not a failure. */
export async function modelProvenance(path: string): Promise<ModelProvenance> {
  const sidecar = `${path}.sha256`;
  if (existsSync(sidecar)) return checkSha256Sidecar(path, sidecar);
  return { verified: false, signaturePresent: existsSync(`${path}.sig`) };
}
