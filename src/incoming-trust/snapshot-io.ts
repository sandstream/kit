import { closeSync, constants, lstatSync, openSync, writeSync, type BigIntStats } from "node:fs";
import { readRegularFileDigest, RegularFileDigestError } from "../regular-file-digest.js";
import { secureFileStrict } from "../utils/secure-perms.js";

export { sameFileObservation as unchanged } from "../regular-file-digest.js";

export function readSnapshotFile(
  source: string,
  expected: BigIntStats,
  maxBytes: number,
  consume?: (chunk: Buffer) => void,
) {
  try {
    return readRegularFileDigest(source, expected, maxBytes, consume);
  } catch (error) {
    if (error instanceof RegularFileDigestError)
      throw new Error(`Incoming snapshot: ${error.code}`, { cause: error });
    throw error;
  }
}

export function copySnapshotFile(
  source: string,
  destination: string,
  expected: BigIntStats,
  maxBytes: number,
) {
  const mode = (expected.mode & 0o111n) !== 0n ? 0o700 : 0o600;
  const output = openSync(
    destination,
    constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
    mode,
  );
  try {
    const result = readSnapshotFile(source, expected, maxBytes, (chunk) => {
      let written = 0;
      while (written < chunk.length) {
        const count = writeSync(output, chunk, written, chunk.length - written);
        if (count === 0) throw new Error("Incoming snapshot: failed-write");
        written += count;
      }
    });
    if (process.platform === "win32") secureFileStrict(destination);
    return result;
  } finally {
    closeSync(output);
  }
}

export function readSnapshotBytes(path: string, info: BigIntStats, maxBytes: number): Buffer {
  const chunks: Buffer[] = [];
  readSnapshotFile(path, info, maxBytes, (chunk) => chunks.push(Buffer.from(chunk)));
  return Buffer.concat(chunks);
}

export function readSnapshotManifest(path: string, maxBytes: number): string {
  const info = lstatSync(path, { bigint: true });
  if (info.size > BigInt(maxBytes)) throw new Error("Incoming snapshot: manifest-limit");
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    readSnapshotBytes(path, info, maxBytes),
  );
}
