/**
 * kit — provenance of a local model file from the sidecars next to it.
 *
 * A `<file>.sha256` is provenance only when it names the file's real SHA-256: kit reads the file in
 * 1 MiB chunks through stdlib `crypto` and compares. A sidecar that names another hash, several
 * hashes, or none is a failure, not a pass. A `<file>.sig` is reported as present and NOT verified: kit holds no key
 * for it here, and a signature nobody checked proves nothing (an empty `.sig` used to count).
 * `kit triage release <file> --minisign-key|--cosign-key` is the command that verifies one.
 */
import { createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readSync } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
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

/**
 * The file's SHA-256, streamed through the one descriptor that was checked to be a regular file
 * (no stat-then-open race), or null when the path is not a regular file.
 */
/**
 * The file's SHA-256, read in chunks through the one handle that was checked to be a regular file
 * (no stat-then-open race), or null when the path is not a regular file.
 */
async function sha256File(path: string): Promise<string | null> {
  let fh: FileHandle;
  try {
    fh = await open(path, "r");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EISDIR") return null; // Windows refuses a folder
    throw err;
  }
  try {
    if (!(await fh.stat()).isFile()) return null;
    const h = createHash("sha256");
    const buf = Buffer.alloc(1024 * 1024);
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      h.update(buf.subarray(0, bytesRead));
    }
    return h.digest("hex");
  } finally {
    await fh.close();
  }
}

/**
 * The sidecar's text, read through one descriptor (no stat-then-read race), or null when it holds
 * more than `MAX_SIDECAR_BYTES`.
 */
function readBounded(path: string): string | null {
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(MAX_SIDECAR_BYTES + 1);
    let n = 0;
    for (;;) {
      const got = readSync(fd, buf, n, buf.length - n, null);
      if (got === 0) break;
      n += got;
      if (n > MAX_SIDECAR_BYTES) return null;
    }
    return buf.subarray(0, n).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

async function checkSha256Sidecar(path: string, sidecar: string): Promise<ModelProvenance> {
  const signaturePresent = existsSync(`${path}.sig`);
  const name = basename(sidecar);
  let text: string;
  try {
    const read = readBounded(sidecar);
    if (read === null) {
      return {
        verified: false,
        signaturePresent,
        checksumMismatch: `${name} is larger than a checksum file`,
      };
    }
    text = read;
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `could not read ${name}: ${why}`,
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
  let actual: string | null;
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
  if (actual === null) {
    return {
      verified: false,
      signaturePresent,
      checksumMismatch: `${name} sits next to something that is not a file`,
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
