/**
 * Read a script file for `gate-bash`, or say why it cannot be read.
 *
 * The file is read the way the shell would open it (a symlink is followed to its target), with
 * three bounds: it is opened without blocking and must be a regular file, so a FIFO or a device
 * never hangs the hook; at most `MAX_SCRIPT_BYTES` are read (the owner, 2026-12-21), and a longer one is cut there; and a NUL
 * byte means it is not text.
 */
import { closeSync, constants, fstatSync, openSync, readSync, realpathSync } from "node:fs";
import { basename } from "node:path";
import { SCRIPT_NAME, isShellName, type ScriptUse } from "./install-gate-script-refs.js";

export const MAX_SCRIPT_BYTES = 64 * 1024;

/** `text`: the script. `skip`: not a shell script, so not this gate's. `why`: cannot be read. */
export type ScriptRead =
  | { kind: "text"; text: string; real: string; cut: string | null }
  | { kind: "skip" }
  | { kind: "missing" }
  | { kind: "unreadable"; why: string };

/** The first `MAX_SCRIPT_BYTES` of a script, up to its last whole line, and what was left out. */
export function cutToSize(script: Buffer | string): { text: string; cut: string | null } {
  const bytes = Buffer.from(script);
  if (bytes.length <= MAX_SCRIPT_BYTES) return { text: bytes.toString("utf8"), cut: null };
  const end = bytes.lastIndexOf("\n", MAX_SCRIPT_BYTES - 1);
  const text = bytes.subarray(0, end < 0 ? MAX_SCRIPT_BYTES : end).toString("utf8");
  return {
    text,
    cut: `is larger than ${MAX_SCRIPT_BYTES / 1024} KiB, and only its start was read`,
  };
}

const unreadable = (why: string): ScriptRead => ({ kind: "unreadable", why });

/** At most `MAX_SCRIPT_BYTES + 1` bytes of the open file. */
function readBounded(fd: number): Buffer {
  const buffer = Buffer.alloc(MAX_SCRIPT_BYTES + 1);
  let length = 0;
  while (length < buffer.length) {
    const n = readSync(fd, buffer, length, buffer.length - length, null);
    if (n === 0) break;
    length += n;
  }
  return buffer.subarray(0, length);
}

/** The program a `#!` line names (`#!/usr/bin/env -S bash -e` is `bash`), "" without one. */
export function shebang(text: string): string {
  const words = /^#!\s*([^\n\r]*)/.exec(text)?.[1]?.split(/\s+/) ?? [];
  const at =
    basename(words[0] ?? "") === "env" ? words.findIndex((w, i) => i > 0 && !/^-|=/.test(w)) : 0;
  return basename(words[at] ?? "").replace(/\.exe$/i, "");
}

/** Run by its path: a program in another language or a native binary is not a shell script. */
function notShell(path: string, bytes: Buffer, runnable: boolean): boolean {
  if (/\.(?:exe|cmd|bat|ps1|com)$/i.test(path)) return true;
  const program = shebang(bytes.subarray(0, 512).toString("latin1"));
  if (program) return !isShellName(program);
  // Without a `#!` line the calling shell runs an executable text file itself; NUL bytes mean a
  // binary.
  return (bytes.includes(0) || !runnable) && !SCRIPT_NAME.test(path);
}

/** May the shell run the file by its path? Windows has no mode to ask. */
const executable = (mode: number): boolean => process.platform === "win32" || (mode & 0o111) !== 0;

/**
 * Open the file once and ask that one what it is, so no other file can take its place in between.
 * Without O_NONBLOCK, opening a FIFO waits for a writer; Windows has no FIFO files.
 */
function readOpened(path: string, use: ScriptUse, chmod: boolean): ScriptRead {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = fstatSync(fd);
    if (use === "direct" && stat.isDirectory()) return { kind: "skip" };
    if (!stat.isFile()) return unreadable("is not a regular file");
    const bytes = readBounded(fd);
    if (use === "direct" && notShell(path, bytes, chmod || executable(stat.mode)))
      return { kind: "skip" };
    if (bytes.includes(0)) return unreadable("is a binary file");
    return { kind: "text", ...cutToSize(bytes), real: realpathSync(path) };
  } finally {
    closeSync(fd);
  }
}

/**
 * Read the script at `path`, run as `use`; `chmod` says the command may make it executable first.
 * Never throws, never blocks.
 */
export function readScript(path: string, use: ScriptUse, chmod = false): ScriptRead {
  try {
    return readOpened(path, use, chmod);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return { kind: "missing" };
    return unreadable(`cannot be opened (${code ?? "error"})`);
  }
}
