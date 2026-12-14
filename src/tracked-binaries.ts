/**
 * Binary files committed to git: executables, compiled code and archives.
 *
 * A committed binary is code a reviewer cannot read in a diff. The xz backdoor (CVE-2024-3094)
 * shipped its payload as two "test" files, a binary blob that a build script unpacked. This lists
 * every tracked file whose first bytes are a known executable, compiled-code or archive format,
 * with the git blob id that names its content. Images, fonts and other media are not listed: only
 * the magic numbers below count, so a file is a binary here only when it is one of these formats.
 *
 * Bounded and offline: `git ls-files` lists the files, kit reads at most 512 bytes of each, does
 * not follow a symlink, and runs nothing from the tree. Used by the `kit check` row
 * `tracked binaries` (check-tracked-binaries.ts) and by `kit triage clone`.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { runGit, type GitRun } from "./triage-clone-history.js";

export type BinaryKind =
  | "ELF executable"
  | "Mach-O executable"
  | "Windows PE executable"
  | "WebAssembly module"
  | "Java class"
  | "zip archive"
  | "gzip archive"
  | "xz archive"
  | "bzip2 archive"
  | "7z archive"
  | "zstd archive"
  | "rar archive"
  | "tar archive";

/** Kinds that hold code a machine runs directly, as opposed to an archive that must be unpacked. */
export const EXECUTABLE_KINDS: ReadonlySet<BinaryKind> = new Set<BinaryKind>([
  "ELF executable",
  "Mach-O executable",
  "Windows PE executable",
  "WebAssembly module",
  "Java class",
]);

export interface TrackedBinary {
  path: string;
  /** The git blob id of the indexed content: a change to the file changes it. */
  blob: string;
  kind: BinaryKind;
  size: number;
}

export interface BinaryInventory {
  binaries: TrackedBinary[];
  filesRead: number;
  gaps: string[];
  /** Set when the folder is not a git work tree: nothing is tracked. */
  notGit?: true;
}

export const HEAD_BYTES = 512;
const MAX_FILES = 20_000;

const starts = (head: Buffer, ...bytes: number[]): boolean =>
  head.length >= bytes.length && bytes.every((b, i) => head[i] === b);

/** A Mach-O universal binary and a Java class share 0xCAFEBABE; a class file's major version is 45 or more. */
function cafebabe(head: Buffer): BinaryKind | null {
  if (!starts(head, 0xca, 0xfe, 0xba, 0xbe) || head.length < 8) return null;
  return head.readUInt16BE(6) >= 45 ? "Java class" : "Mach-O executable";
}

const MAGICS: Array<[BinaryKind, number[]]> = [
  ["ELF executable", [0x7f, 0x45, 0x4c, 0x46]],
  ["Mach-O executable", [0xfe, 0xed, 0xfa, 0xce]],
  ["Mach-O executable", [0xfe, 0xed, 0xfa, 0xcf]],
  ["Mach-O executable", [0xce, 0xfa, 0xed, 0xfe]],
  ["Mach-O executable", [0xcf, 0xfa, 0xed, 0xfe]],
  ["WebAssembly module", [0x00, 0x61, 0x73, 0x6d]],
  ["zip archive", [0x50, 0x4b, 0x03, 0x04]],
  ["zip archive", [0x50, 0x4b, 0x05, 0x06]],
  ["gzip archive", [0x1f, 0x8b]],
  ["xz archive", [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ["7z archive", [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
  ["zstd archive", [0x28, 0xb5, 0x2f, 0xfd]],
  ["rar archive", [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]],
];

/** True when the header holds a NUL byte: the short magics below are only trusted on binary content. */
const hasNul = (head: Buffer): boolean => head.includes(0);

/** The format the first bytes of a file name, or null for anything else. Pure. */
export function binaryKind(head: Buffer): BinaryKind | null {
  const fat = cafebabe(head);
  if (fat) return fat;
  for (const [kind, bytes] of MAGICS) if (starts(head, ...bytes)) return kind;
  // Two- and three-byte magics a text file could start with: trusted only on binary content.
  if (starts(head, 0x4d, 0x5a) && hasNul(head)) return "Windows PE executable";
  if (starts(head, 0x42, 0x5a, 0x68) && head[3] >= 0x31 && head[3] <= 0x39 && hasNul(head))
    return "bzip2 archive";
  if (head.length >= 262 && head.subarray(257, 262).toString("latin1") === "ustar")
    return "tar archive";
  return null;
}

/** One `git ls-files -s -z` record: mode, blob, stage, path. Symlinks and submodules are not files. */
export function parseIndex(listing: string): Array<{ path: string; blob: string }> {
  const out: Array<{ path: string; blob: string }> = [];
  for (const record of listing.split("\0")) {
    const tab = record.indexOf("\t");
    if (tab < 0) continue;
    const [mode, blob, stage] = record.slice(0, tab).split(" ");
    if (stage !== "0" || !/^100(644|755)$/.test(mode) || !blob) continue;
    out.push({ path: record.slice(tab + 1), blob });
  }
  return out;
}

const NO_FOLLOW = constants.O_NOFOLLOW;
const OPEN_FLAGS = constants.O_RDONLY | (NO_FOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

/** The first bytes and size of a regular file, read through one descriptor; null when it is not one. */
function headOf(path: string): { head: Buffer; size: number } | null {
  let fd: number;
  try {
    fd = openSync(path, OPEN_FLAGS);
  } catch {
    return null; // a symlink (ELOOP), deleted in the work tree, or no permission
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    if (NO_FOLLOW === undefined && lstatSync(path).isSymbolicLink()) return null;
    const head = Buffer.alloc(Math.min(HEAD_BYTES, st.size));
    return { head: head.subarray(0, readSync(fd, head, 0, head.length, 0)), size: st.size };
  } finally {
    closeSync(fd);
  }
}

/** Every tracked file in `root` whose content is a binary format above. */
export function listTrackedBinaries(
  root: string,
  git: GitRun = runGit,
  maxFiles = MAX_FILES,
): BinaryInventory {
  const listing = git(root, ["ls-files", "-s", "-z"]);
  if (listing === null) {
    // A work tree whose listing failed (or outgrew the output limit) is a gap, never "not git".
    const inside = git(root, ["rev-parse", "--is-inside-work-tree"])?.trim() === "true";
    if (!inside) return { binaries: [], filesRead: 0, gaps: [], notGit: true };
    return {
      binaries: [],
      filesRead: 0,
      gaps: ["git ls-files failed or its output was too large"],
    };
  }
  const entries = parseIndex(listing);
  const inv: BinaryInventory = { binaries: [], filesRead: 0, gaps: [] };
  if (entries.length > maxFiles) inv.gaps.push(`file limit reached (${maxFiles})`);
  for (const { path, blob } of entries.slice(0, maxFiles)) {
    const read = headOf(join(root, ...path.split("/")));
    if (!read) continue;
    inv.filesRead++;
    const kind = binaryKind(read.head);
    if (kind) inv.binaries.push({ path, blob, kind, size: read.size });
  }
  return inv;
}
