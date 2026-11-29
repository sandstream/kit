import { constants, type BigIntStats } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { resolve } from "node:path";
import { sameFileObservation } from "./regular-file-digest.js";

const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

export class BuildFileError extends Error {
  constructor(readonly code: "not-regular" | "changed") {
    super(code);
    this.name = "BuildFileError";
  }
}

function requireSameFile(before: BigIntStats, after: BigIntStats): void {
  if (!after.isFile() || !sameFileObservation(before, after)) throw new BuildFileError("changed");
}

/** Validate the opened file against its path. The caller closes the returned handle. */
export async function openBuildFile(
  path: string,
): Promise<{ handle: FileHandle; size: bigint; verify(): Promise<void> }> {
  const absolute = resolve(path);
  const before = await lstat(absolute, { bigint: true });
  if (!before.isFile()) throw new BuildFileError("not-regular");
  const handle = await open(absolute, READ_FLAGS, 0o600);
  const verify = async () => {
    requireSameFile(before, await handle.stat({ bigint: true }));
    requireSameFile(before, await lstat(absolute, { bigint: true }));
  };
  try {
    await verify();
    return { handle, size: before.size, verify };
  } catch (error) {
    await handle.close().catch(() => undefined);
    throw error;
  }
}

/** Fill the requested span and leave any readable prefix in the buffer on failure. */
export async function readBuildSpan(
  handle: FileHandle,
  buffer: Buffer,
  pos: number,
): Promise<{ count: number; problem?: "eof" | "read-error" }> {
  let count = 0;
  try {
    while (count < buffer.length) {
      const { bytesRead } = await handle.read(buffer, count, buffer.length - count, pos + count);
      if (bytesRead === 0) return { count, problem: "eof" };
      count += bytesRead;
    }
  } catch {
    return { count, problem: "read-error" };
  }
  return { count };
}
