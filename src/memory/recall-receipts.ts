/**
 * Recall receipts: which stored messages reached which session, and how many were left out
 * (owner decision B238; kit-research `mnem-vs-kit`).
 *
 * Each search and session-start brief appends one line to `recall-receipts.jsonl` beside the memory
 * database: the rows shown, by uuid and content hash, and the counts left out by the limit and by
 * quarantine. It answers "was this row ever put in front of an agent, and which session saw it?".
 *
 *   - No message text and no search text is written: the query is a hash.
 *   - Local only. The file is outside the database, so `sync`, `backup` and `merge` do not carry it.
 *   - Best effort. A receipt that cannot be written never stops a recall, and read-only mode writes
 *     none, so an absent receipt does not prove that a row was not shown.
 *   - At 1 MB the file becomes `.1`, replacing the last one: about two files are kept.
 *
 * The session is the one the hook payload names (Claude Code and Codex), else the environment's.
 *
 * Covered: `kit memory search`, the MCP `kit_memory` tool and the session-start brief. Not covered:
 * the other commands that print stored text (`resume`, `area`, `context`).
 */
import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isReadOnlyMode } from "../read-only-mode.js";
import { secureFile } from "../utils/secure-perms.js";
import { SAID_SOMETHING_SQL } from "./content.js";
import { getMemoryDbPath, recordQuery, type SearchOptions, searchMessages } from "./db.js";
import { projectRecallClause } from "./project-recall-scope.js";
import type { SearchHit } from "./types.js";

const MAX_BYTES = 1_000_000;
/** How far past the limit matches are counted; more is reported as "at least". */
const COUNT_PAST = 200;

export type RecallSurface = "search" | "exact" | "mcp" | "session-start";

export interface LeftOut {
  limit: number;
  quarantined: number;
  /** The limit count stopped at a ceiling, so there may be more. */
  atLeast?: true;
}

export interface RecallReceipt {
  at: string;
  surface: RecallSurface;
  session: string | null;
  project: string | null;
  query: string | null;
  shown: { uuid: string | null; sha256: string }[];
  leftOut: LeftOut;
}

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

/** The receipts file, or null for an in-memory database. */
function receiptsPath(): string | null {
  const db = getMemoryDbPath();
  return db === ":memory:" ? null : join(dirname(db), "recall-receipts.jsonl");
}

function sessionId(env: NodeJS.ProcessEnv): string | null {
  return env.CLAUDE_CODE_SESSION_ID?.trim() || env.CODEX_THREAD_ID?.trim() || null;
}

/** Messages of a project a brief may show, and those quarantine holds back. */
export function countRecallable(
  db: DatabaseSync,
  root: string,
): { recallable: number; quarantined: number } {
  const scope = projectRecallClause(db, root);
  const row = db
    .prepare(
      `SELECT COALESCE(SUM(m.quarantined = 0), 0) AS recallable,
              COALESCE(SUM(m.quarantined != 0), 0) AS quarantined
       FROM messages m WHERE m.content IS NOT NULL AND m.content != ''
         AND ${SAID_SOMETHING_SQL} AND ${scope.sql}`,
    )
    .get(...scope.params) as { recallable: number; quarantined: number };
  return { recallable: row.recallable, quarantined: row.quarantined };
}

/**
 * The session-start brief's account of itself (owner decision B239): how much of each kind it shows,
 * and what the block costs in characters. Counts only, so it holds no stored text.
 */
export function briefAccount(kinds: [string, number, number][], characters: number): string {
  const parts = kinds
    .filter(([, , total]) => total > 0)
    .map(([kind, shown, total]) => `${shown} of ${total} ${kind}`);
  return `Shown: ${parts.join(", ")} (${characters} characters).`;
}

/** Append one line and return the file's size after it. */
function appendLine(path: string, line: string): number {
  const fd = openSync(path, "a", 0o600);
  try {
    if (fstatSync(fd).size === 0) secureFile(path);
    writeSync(fd, line);
    return fstatSync(fd).size;
  } finally {
    closeSync(fd);
  }
}

/** Append one receipt. Never throws. */
export function writeReceipt(
  surface: RecallSurface,
  hits: readonly SearchHit[],
  leftOut: LeftOut,
  about: { project?: string; query?: string; session?: string } = {},
): void {
  const path = receiptsPath();
  if (!path || isReadOnlyMode()) return;
  const receipt: RecallReceipt = {
    ...{ at: new Date().toISOString(), surface, session: about.session ?? sessionId(process.env) },
    project: about.project ?? null,
    query: about.query === undefined ? null : sha256(about.query),
    shown: hits.map((h) => ({ uuid: h.uuid, sha256: sha256(h.content ?? "") })),
    leftOut,
  };
  try {
    // Past the limit the file becomes `.1` and the next receipt starts a new one. The rename comes
    // after the close: Windows does not rename an open file.
    const size = appendLine(path, JSON.stringify(receipt) + "\n");
    if (size > MAX_BYTES) renameSync(path, `${path}.1`);
  } catch {
    // A receipt is a record, not a gate: the recall it describes goes on.
  }
}

/** How many matches a ranked search left out, by its limit and by quarantine. */
function countLeftOut(
  db: DatabaseSync,
  query: string,
  shown: number,
  opts: SearchOptions,
): LeftOut {
  const limit = shown + COUNT_PAST + 1;
  const count = (includeQuarantined: boolean) =>
    searchMessages(db, query, { ...opts, limit, recencyBoost: false, includeQuarantined }).length;
  const seen = count(opts.includeQuarantined ?? false);
  const quarantined = opts.includeQuarantined || seen === limit ? 0 : count(true) - seen;
  return {
    limit: Math.min(Math.max(0, seen - shown), COUNT_PAST),
    quarantined: Math.max(0, quarantined),
    ...(seen === limit ? { atLeast: true as const } : {}),
  };
}

/** Log one ranked search (the adoption count) and write its receipt. Never throws. */
export function recordSearch(
  db: DatabaseSync,
  surface: "search" | "mcp",
  query: string,
  hits: readonly SearchHit[],
  opts: SearchOptions,
): void {
  try {
    recordQuery(db, { query, hitCount: hits.length, projectPath: opts.projectPath });
    const leftOut = countLeftOut(db, query, hits.length, opts);
    writeReceipt(surface, hits, leftOut, { project: opts.projectPath, query });
  } catch {
    // logging is non-critical
  }
}

function linesOf(path: string): string[] {
  try {
    return readFileSync(path, "utf8").split("\n").filter(Boolean);
  } catch {
    return [];
  }
}

/** Receipts, newest first; with `uuid`, only those that showed that message. */
export function readReceipts(uuid?: string): RecallReceipt[] {
  const path = receiptsPath();
  if (!path) return [];
  const out: RecallReceipt[] = [];
  for (const line of [...linesOf(`${path}.1`), ...linesOf(path)]) {
    try {
      const receipt = JSON.parse(line) as RecallReceipt;
      if (!Array.isArray(receipt.shown) || !receipt.leftOut) continue;
      if (uuid === undefined || receipt.shown.some((s) => s.uuid === uuid)) out.push(receipt);
    } catch {
      // a line cut short by a crash is skipped
    }
  }
  return out.reverse();
}

export const describeLeftOut = (l: LeftOut): string =>
  `${l.limit}${l.atLeast ? " or more" : ""} left out by the limit, ${l.quarantined} quarantined`;
