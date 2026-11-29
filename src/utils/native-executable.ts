/**
 * The native executable format a file starts with, read from its first bytes: PE (Windows),
 * ELF (Linux and Unix) or Mach-O (macOS). The twin of `executable_format` in
 * `skills/triage/scripts/skill_binaries.py` (`kit triage skill`); both are tested on the same
 * headers (`src/native-executable-twins.test.ts`).
 *
 *   - PE: `MZ`, and `PE\0\0` at the offset the DOS header names (e_lfanew) when the file holds it.
 *     An `MZ` file without that signature is named when its first 64 bytes hold a NUL, which text
 *     never does: a DOS stub, or a PE cut short.
 *   - ELF: `\x7fELF`.
 *   - Mach-O: `feedface` / `feedfacf` in either byte order, and the universal (fat) header
 *     `cafebabe` / `cafebabf`. A Java class file also starts `cafebabe`: the next four bytes count a
 *     fat header's architectures (a handful) and hold a class file's version (major >= 45).
 *
 * Nothing is run and nothing past the header is decoded.
 */
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

const EXECUTABLE_HEAD_BYTES = 4096;
const JAVA_MIN_MAJOR = 45;
const MACHO = new Set(["feedface", "cefaedfe", "feedfacf", "cffaedfe"]);
const FAT = new Set(["cafebabe", "cafebabf"]);

function pe(head: Buffer, size: number): string | null {
  if (head.length >= 0x40) {
    const offset = head.readUInt32LE(0x3c);
    if (offset + 24 <= head.length && head.toString("latin1", offset, offset + 4) === "PE\0\0") {
      const characteristics = head.readUInt16LE(offset + 22);
      return characteristics & 0x2000 ? "PE, Windows DLL" : "PE, Windows executable";
    }
    if (offset + 4 <= size && offset + 4 > head.length)
      return "PE header beyond the first 4 KB, Windows executable";
  }
  return head.subarray(0, 0x40).includes(0) ? "MZ, DOS or Windows executable header" : null;
}

/** The format `head` (a file's first bytes; `size` its whole length) starts, or null. Pure. */
export function executableFormat(head: Buffer, size = head.length): string | null {
  if (head.toString("latin1", 0, 2) === "MZ") return pe(head, size);
  const magic = head.subarray(0, 4).toString("hex");
  if (magic === "7f454c46") return "ELF, Linux or Unix executable";
  if (MACHO.has(magic)) return "Mach-O, macOS executable";
  if (FAT.has(magic) && head.length >= 8) {
    const count = head.readUInt32BE(4);
    return count > 0 && count < JAVA_MIN_MAJOR ? "Mach-O universal, macOS executable" : null;
  }
  return null;
}

// Opened without following a symlink and without blocking on a FIFO, then checked through the
// descriptor, so nothing can change between the check and the read. Windows has neither flag
// (they are undefined there): the caller's directory walk already skips links and special files.
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

/** executableFormat of a regular file; null for a symlink, a directory or an unreadable file. */
export function fileExecutableFormat(path: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, OPEN_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    const head = Buffer.alloc(Math.min(EXECUTABLE_HEAD_BYTES, st.size));
    const n = readSync(fd, head, 0, head.length, 0);
    return executableFormat(head.subarray(0, n), st.size);
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}
