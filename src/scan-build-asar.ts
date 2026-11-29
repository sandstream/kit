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
import type { FileHandle } from "node:fs/promises";
import type { SecretFinding } from "./utils/redactSecrets.js";
import { archiveEvidenceSchema, type ArchiveEvidence } from "./finding-evidence.js";
import { BuildFileError, openBuildFile, readBuildSpan } from "./scan-build-file.js";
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
    const { count, problem } = await readBuildSpan(handle, buffer.subarray(0, length), position);
    if (count) recordMatches(buffer.subarray(0, count), position, rel, state);
    if (problem) {
      const reason = problem === "eof" ? "ASAR ended early" : "ASAR could not be read completely";
      throw new AsarScanIncompleteError(reason, state.findings);
    }
    if (position + length === size) break;
  }
}

async function scanRegularAsar(
  path: string,
  rel: string,
  opts: WindowOptions,
  state: MatchState,
): Promise<ArchiveSecret[] | "too-large"> {
  const { handle, size, verify } = await openBuildFile(path);
  try {
    if (size > MAX_ASAR_BYTES) return "too-large";
    await scanWindows(handle, rel, windowPlan(Number(size), opts), state);
    await verify();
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
    return await scanRegularAsar(path, rel, opts, state);
  } catch (error) {
    if (error instanceof AsarScanIncompleteError) throw error;
    if (error instanceof BuildFileError) {
      const reason =
        error.code === "changed"
          ? "ASAR changed while being scanned"
          : "ASAR is not a regular file";
      throw new AsarScanIncompleteError(reason, state.findings);
    }
    throw new AsarScanIncompleteError("ASAR could not be read completely", state.findings);
  }
}
