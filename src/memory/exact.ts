/**
 * `kit memory search --exact`: every message that holds a marker, character for character.
 *
 * The full-text index splits on punctuation and matches prefixes, so a search for a marker that
 * occurs 13 times returned 37 messages and put only 8 of the 13 in the first 20 (kit-research
 * `memory-marker-search-vs-kit`; owner decision B350). This reads the stored text instead:
 *
 *   - the same case and the same punctuation, spaces included;
 *   - a whole word: `MARK-1` is not found in `MARK-10`, `XMARK-1` or `MARK-1-b`, and is found in
 *     `(MARK-1).`;
 *   - every match is counted. Rows past the limit, and quarantined rows, are numbers, never silence.
 *
 * It reads each row in scope, so it is slower than the index. Deterministic, no model.
 */
import type { DatabaseSync } from "node:sqlite";
import { projectRecallClause } from "./project-recall-scope.js";
import type { SearchHit } from "./types.js";

export interface ExactOptions {
  limit: number;
  projectPath?: string;
  includeQuarantined?: boolean;
}

export interface ExactResult {
  hits: SearchHit[];
  /** Matching messages in scope that may be shown, those past the limit included. */
  total: number;
  /** Matching messages left out because they are quarantined. */
  quarantined: number;
}

const WORD = String.raw`[\p{L}\p{N}_]`;

/** Matches `marker` where no letter, digit, `_` or joining hyphen makes it part of a longer word. */
export function exactPattern(marker: string): RegExp {
  const literal = marker.replace(/[\\^$.*+?()[\]{}|/]/g, String.raw`\$&`);
  const before = new RegExp(`^${WORD}`, "u").test(marker) ? `(?<!${WORD}|${WORD}-)` : "";
  const after = new RegExp(`${WORD}$`, "u").test(marker) ? `(?!${WORD}|-${WORD})` : "";
  return new RegExp(`${before}${literal}${after}`, "u");
}

/** Every message in scope that holds `marker`, newest first. */
export function searchExact(db: DatabaseSync, marker: string, opts: ExactOptions): ExactResult {
  const scope = opts.projectPath ? projectRecallClause(db, opts.projectPath) : null;
  const rows = db
    .prepare(
      `SELECT m.id AS id, m.uuid AS uuid, m.session_id AS sessionId, m.role AS role,
              m.content AS content, m.timestamp AS timestamp, m.cwd AS cwd,
              m.git_branch AS gitBranch, s.harness AS harness, m.quarantined AS quarantined
       FROM messages m
       LEFT JOIN sessions s ON s.session_id = m.session_id
       WHERE instr(m.content, ?) > 0${scope ? ` AND ${scope.sql}` : ""}
       ORDER BY m.timestamp DESC, m.id DESC`,
    )
    .iterate(marker, ...(scope?.params ?? []));
  const pattern = exactPattern(marker);
  const result: ExactResult = { hits: [], total: 0, quarantined: 0 };
  for (const row of rows as Iterable<SearchHit & { quarantined?: number }>) {
    if (!pattern.test(row.content ?? "")) continue;
    const { quarantined, ...hit } = row;
    if (quarantined && !opts.includeQuarantined) {
      result.quarantined++;
      continue;
    }
    if (result.total++ < opts.limit) result.hits.push(hit);
  }
  return result;
}
