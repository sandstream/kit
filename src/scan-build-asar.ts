/**
 * Electron's `app.asar`, scanned as bytes.
 *
 * `kit security scan-build` exists because what ships is readable, and a model will take apart
 * any Electron app (kit-research `thomas-wolf-future-of-software-vs-kit`). But it read only text
 * extensions, so a key inside `dist/linux-unpacked/resources/app.asar` passed with a green line.
 *
 * An asar is a JSON header followed by the packed files, concatenated and uncompressed, so the
 * credential shapes can be matched on the raw bytes with no extractor and no dependency. An asar
 * is often far over the 5 MiB text-file budget, so it is read in windows that overlap by more
 * than any credential shape is long.
 */
import { constants, type BigIntStats } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { resolve } from "node:path";
import type { SecretFinding } from "./utils/redactSecrets.js";
import { archiveEvidenceSchema, type ArchiveEvidence } from "./finding-evidence.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { findBuildMatches } from "./scan-build-sourcemap.js";

export type ArchiveSecret = SecretFinding & { evidence: ArchiveEvidence };

export class AsarScanIncompleteError extends Error {
  constructor(
    message: string,
    readonly findings: ArchiveSecret[],
  ) {
    super(message);
    this.name = "AsarScanIncompleteError";
  }
}

/** Larger than this, the asar is reported as not scanned rather than read. */
const MAX_ASAR_BYTES = 1024n * 1024n * 1024n;
const WINDOW = 4 * 1024 * 1024;
/** Longer than any shape kit matches, a 4096-bit PEM private key included. */
const OVERLAP = 64 * 1024;
const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

type WindowOptions = { window?: number; overlap?: number };
type WindowPlan = { size: number; window: number; overlap: number };

interface MatchState {
  seen: Set<string>;
  findings: ArchiveSecret[];
}

function windowPlan(size: number, opts: WindowOptions): WindowPlan {
  const window = opts.window ?? WINDOW;
  const overlap = opts.overlap ?? OVERLAP;
  if (!Number.isSafeInteger(window) || window > WINDOW || !Number.isSafeInteger(overlap)) {
    throw new Error("Invalid ASAR window size");
  }
  if (overlap < 0 || overlap >= window) throw new Error("Invalid ASAR window overlap");
  return { size, window, overlap };
}

async function fillWindow(handle: FileHandle, buffer: Buffer, position: number) {
  let count = 0;
  try {
    while (count < buffer.length) {
      const { bytesRead } = await handle.read(
        buffer,
        count,
        buffer.length - count,
        position + count,
      );
      if (bytesRead === 0) return { count, problem: "ASAR ended early" };
      count += bytesRead;
    }
  } catch {
    return { count, problem: "ASAR could not be read completely" };
  }
  return { count };
}

function recordMatches(bytes: Buffer, position: number, rel: string, state: MatchState): void {
  for (const { label, preview, offset } of findBuildMatches(bytes.toString("latin1"))) {
    const byteOffset = position + offset;
    const id = `${label}\0${byteOffset}`;
    if (state.seen.has(id)) continue;
    state.seen.add(id);
    const evidence = archiveEvidenceSchema.parse({ file: rel, byteOffset, pattern: label });
    state.findings.push({ label, preview, evidence });
  }
}

async function scanWindows(
  handle: FileHandle,
  rel: string,
  { size, window, overlap }: WindowPlan,
  state: MatchState,
): Promise<void> {
  const buffer = Buffer.alloc(Math.min(window, size));
  for (let position = 0; position < size; position += window - overlap) {
    const length = Math.min(window, size - position);
    const { count, problem } = await fillWindow(handle, buffer.subarray(0, length), position);
    if (count) recordMatches(buffer.subarray(0, count), position, rel, state);
    if (problem) throw new AsarScanIncompleteError(problem, state.findings);
    if (position + length === size) break;
  }
}

function requireSameFile(before: BigIntStats, after: BigIntStats, state: MatchState): void {
  if (!after.isFile() || !sameFileObservation(before, after)) {
    throw new AsarScanIncompleteError("ASAR changed while being scanned", state.findings);
  }
}

async function scanRegularAsar(
  path: string,
  rel: string,
  opts: WindowOptions,
  state: MatchState,
): Promise<ArchiveSecret[] | "too-large"> {
  const before = await lstat(path, { bigint: true });
  if (!before.isFile())
    throw new AsarScanIncompleteError("ASAR is not a regular file", state.findings);
  const handle = await open(path, READ_FLAGS, 0o600);
  try {
    requireSameFile(before, await handle.stat({ bigint: true }), state);
    if (before.size > MAX_ASAR_BYTES) return "too-large";
    await scanWindows(handle, rel, windowPlan(Number(before.size), opts), state);
    requireSameFile(before, await handle.stat({ bigint: true }), state);
    requireSameFile(before, await lstat(path, { bigint: true }), state);
    return state.findings;
  } finally {
    await handle.close();
  }
}

/** Scan exact overlapping byte windows, with one finding per matching byte offset. */
export async function findAsarSecrets(
  path: string,
  rel: string,
  opts: WindowOptions = {},
): Promise<ArchiveSecret[] | "too-large"> {
  const state: MatchState = { seen: new Set(), findings: [] };
  try {
    return await scanRegularAsar(resolve(path), rel, opts, state);
  } catch (error) {
    if (error instanceof AsarScanIncompleteError) throw error;
    throw new AsarScanIncompleteError("ASAR could not be read completely", state.findings);
  }
}
