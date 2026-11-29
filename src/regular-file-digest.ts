import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  type BigIntStats,
} from "node:fs";
import { sameIdentity } from "./utils/same-file.js";

export class RegularFileDigestError extends Error {
  constructor(readonly code: "unsupported-file" | "input-limit" | "source-changed") {
    super(code);
    this.name = "RegularFileDigestError";
  }
}

export function sameFileObservation(before: BigIntStats, after: BigIntStats): boolean {
  return (
    sameIdentity(before, after) &&
    before.mode === after.mode &&
    before.size === after.size &&
    before.mtimeNs === after.mtimeNs &&
    before.ctimeNs === after.ctimeNs &&
    before.nlink === after.nlink
  );
}

/** Read a bounded regular file from one checked handle. Consume each chunk before the next read. */
export function readRegularFileDigest(
  path: string,
  expected: BigIntStats,
  maxBytes: number,
  consume?: (chunk: Buffer) => void,
) {
  if (!expected.isFile()) throw new RegularFileDigestError("unsupported-file");
  if (expected.size > BigInt(maxBytes)) throw new RegularFileDigestError("input-limit");
  // Open an existing file only. The mode is ignored without O_CREAT.
  const input = openSync(
    path,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    0o600,
  );
  try {
    if (!sameFileObservation(expected, fstatSync(input, { bigint: true })))
      throw new RegularFileDigestError("source-changed");
    const executable = (expected.mode & 0o111n) !== 0n;
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(64 * 1024);
    const expectedSize = Number(expected.size);
    let size = 0;
    while (size <= expectedSize) {
      const count = readSync(
        input,
        buffer,
        0,
        Math.min(buffer.length, expectedSize + 1 - size),
        null,
      );
      if (count === 0) break;
      size += count;
      if (size > expectedSize) throw new RegularFileDigestError("source-changed");
      const chunk = buffer.subarray(0, count);
      hash.update(chunk);
      consume?.(chunk);
    }
    if (
      size !== expectedSize ||
      !sameFileObservation(expected, fstatSync(input, { bigint: true })) ||
      !sameFileObservation(expected, lstatSync(path, { bigint: true }))
    )
      throw new RegularFileDigestError("source-changed");
    return { size, sha256: hash.digest("hex"), executable };
  } finally {
    closeSync(input);
  }
}
