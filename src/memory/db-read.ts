import type { DatabaseSync } from "node:sqlite";
import { existsSync } from "node:fs";
import { getMemoryDbPath, openMemoryDb, openMemoryDbReadOnly } from "./db.js";

const READ_ONLY_FS_CODES = new Set(["EACCES", "EPERM", "EROFS"]);
const SQLITE_READONLY = 8;
const SQLITE_CANTOPEN = 14;

/** True when an open failed because the store cannot be written here, not because it is broken. */
export function isNotWritableError(err: unknown): boolean {
  const e = err as { code?: unknown; errcode?: unknown };
  if (typeof e?.code === "string" && READ_ONLY_FS_CODES.has(e.code)) return true;
  const primary = typeof e?.errcode === "number" ? e.errcode & 0xff : undefined;
  return primary === SQLITE_READONLY || primary === SQLITE_CANTOPEN;
}

/**
 * Open the memory DB for a command that mainly reads (search, stats, threads).
 * It opens read-write when it can, so the store is migrated and the query log is kept.
 * A sandboxed agent (Claude Code, T3 Code, Codex) often cannot write ~/.kit; then the
 * command reads an existing store read-only instead of failing. `writable` says which.
 */
export function openMemoryDbForRead(path: string = getMemoryDbPath()): {
  db: DatabaseSync;
  writable: boolean;
} {
  try {
    return { db: openMemoryDb(path), writable: true };
  } catch (err) {
    if (path === ":memory:" || !existsSync(path) || !isNotWritableError(err)) throw err;
    return { db: openMemoryDbReadOnly(path), writable: false };
  }
}
