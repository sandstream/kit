/**
 * Internal memory module interface (modules plan, phase 2a).
 *
 * Callers outside `src/memory/` should depend on this narrow surface instead of
 * opening SQLite directly or importing internal table/migration modules.
 *
 * No raw `DatabaseSync` handle is exposed here, and write operations refuse
 * cleanly when the store was opened read-only.
 */
import { existsSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import {
  countTombstones,
  forgetMemory,
  getMemoryDbPath,
  getStats,
  openMemoryDb,
  openMemoryDbReadOnly,
  searchMessages,
  type ForgetProof,
  type SearchOptions,
} from "./db.js";
import { isNotWritableError } from "./db-read.js";
import {
  palAdd,
  palDone,
  palForget,
  palList,
  palShow,
  type PalAddInput,
  type PalListOptions,
  type PendingAction,
} from "./pal.js";
import type { PalForgetResult } from "./pal-forget.js";
import type { MemoryStats, SearchHit } from "./types.js";
import type { PalClaimOwner } from "./pal-state-codec.js";

// Narrow public facades for non-memory callers (modules plan, phases 2b–2c).
export { findInjection, sanitizeForPrompt, type InjectionConfidence } from "./injection.js";
export { STORED_DATA_NOTICE, framedRecall } from "./hook-recall.js";
export { getCurrentProjectRoot, resolveLocalProjectPath } from "./project.js";
export { getCanonicalProjectRoot } from "./canonical-root.js";
export {
  getMemoryDir,
  getMemoryDbPath,
  openMemoryDb,
  openMemoryDbReadOnly,
  searchMessages,
  getStats,
} from "./db.js";
export {
  palAdd,
  palDone,
  palList,
  palSyncFindings,
  type SyncFinding,
  type SyncFindingsResult,
} from "./pal.js";
export { revisionTransaction } from "./pal-revisions.js";
export { recordSearch } from "./recall-receipts.js";
export { unmatchedWords } from "./unmatched.js";
export { searchShared, type SharedEntry } from "./shared.js";
export { installMemoryHooks, installCodexMemoryHooks, allMemoryHooksLiveness } from "./install.js";
export { getClaudeProjectsDir } from "./parser.js";
export type { LearnCandidate } from "./learn.js";
export type { ReplayableInjectionDetector, ReplayableInjectionFinding } from "./scan.js";
export { mergeToolOutcome, toolOutcome, type ToolOutcome } from "./tool-events.js";

export type MemoryModuleOpenResult =
  | { state: "missing"; path: string }
  | { state: "unreadable"; path: string; reason: string }
  | { state: "ready"; path: string; writable: boolean; store: MemoryStoreHandle };

export interface MemoryPalHandle {
  list(opts?: PalListOptions): PendingAction[];
  add(input: PalAddInput): string;
  done(id: string): boolean;
  show(id: string): ReturnType<typeof palShow>;
  forget(id: string, opts: { expectedFrontier: string; owner?: PalClaimOwner }): PalForgetResult;
}

export interface MemoryStoreHandle {
  readonly path: string;
  readonly writable: boolean;
  search(query: string, opts?: SearchOptions): SearchHit[];
  stats(): MemoryStats;
  forget(uuid: string, reason?: string): ForgetProof;
  tombstoneCount(): number;
  readonly pal: MemoryPalHandle;
  close(): void;
}

export interface OpenMemoryModuleOptions {
  /** Path to `memory.db`. Defaults to `getMemoryDbPath()`. */
  path?: string;
  /** Open read-only even when the file is writable. */
  readOnly?: boolean;
  /** Create and migrate the store if it does not exist yet. Defaults to false. */
  create?: boolean;
}

function assertWritable(writable: boolean, op: string): void {
  if (!writable) {
    throw new Error(`memory store is read-only; cannot perform ${op}`);
  }
}

function createHandle(db: DatabaseSync, path: string, writable: boolean): MemoryStoreHandle {
  const pal: MemoryPalHandle = {
    list: (opts = {}) => palList(db, writable ? opts : { ...opts, readOnly: true }),
    add: (input) => {
      assertWritable(writable, "pal.add");
      return palAdd(db, input);
    },
    done: (id) => {
      assertWritable(writable, "pal.done");
      return palDone(db, id);
    },
    show: (id) => palShow(db, id),
    forget: (id, opts) => {
      assertWritable(writable, "pal.forget");
      return palForget(db, id, opts);
    },
  };

  return {
    path,
    writable,
    search: (query, opts = {}) => searchMessages(db, query, opts),
    stats: () => getStats(db),
    forget: (uuid, reason) => {
      assertWritable(writable, "forget");
      return forgetMemory(db, uuid, reason);
    },
    tombstoneCount: () => countTombstones(db),
    pal,
    close: () => {
      db.close();
    },
  };
}

function openValidatedReadOnly(path: string): MemoryModuleOpenResult {
  const db = openMemoryDbReadOnly(path);
  try {
    getStats(db);
  } catch (err) {
    db.close();
    throw err;
  }
  return { state: "ready", path, writable: false, store: createHandle(db, path, false) };
}

function toUnreadable(path: string, err: unknown): MemoryModuleOpenResult {
  const reason = err instanceof Error ? err.message : String(err);
  return { state: "unreadable", path, reason };
}

function canFallbackReadOnly(
  path: string,
  isInMemory: boolean,
  readOnly: boolean,
  err: unknown,
): boolean {
  return !isInMemory && !readOnly && existsSync(path) && isNotWritableError(err);
}

/**
 * Open the memory module with an explicit state distinguishing:
 * - `missing`: no store file exists (and `create` was not requested)
 * - `unreadable`: the file exists but cannot be opened or validated as a memory store
 * - `ready`: opened cleanly with a narrow `MemoryStoreHandle`
 *
 * A store that is expected to exist but is unreadable is never reported as empty or ready.
 */
export function openMemoryModule(opts: OpenMemoryModuleOptions = {}): MemoryModuleOpenResult {
  const path = opts.path ?? getMemoryDbPath();
  const isInMemory = path === ":memory:";

  if (!isInMemory && !opts.create && !existsSync(path)) {
    return { state: "missing", path };
  }

  try {
    if (opts.readOnly) {
      return openValidatedReadOnly(path);
    }
    const db = openMemoryDb(path);
    return { state: "ready", path, writable: true, store: createHandle(db, path, true) };
  } catch (err) {
    if (!canFallbackReadOnly(path, isInMemory, Boolean(opts.readOnly), err)) {
      return toUnreadable(path, err);
    }
    try {
      return openValidatedReadOnly(path);
    } catch (readErr) {
      return toUnreadable(path, readErr);
    }
  }
}
