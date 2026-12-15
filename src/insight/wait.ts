/**
 * Where a session's time goes: the agent working, or the agent waiting on the person.
 * A turn runs from a prompt the person typed to the last assistant message before the next one;
 * the wait is the time from that last assistant message to the next typed prompt.
 * Pure: rows in, numbers out. No model calls, equal rows give equal output.
 */
import type { DatabaseSync } from "node:sqlite";

export interface WaitRow {
  sessionId: string;
  harness: string;
  type: string;
  content: string | null;
  timestamp: string | null;
}

export interface WaitSummary {
  sessions: number;
  turns: number;
  agentMs: number;
  waitMs: number;
  waitMedianMs: number | null;
  waitP90Ms: number | null;
}

export interface WaitReport extends WaitSummary {
  byHarness: Record<string, WaitSummary>;
}

/**
 * A user-role row that is a tool result, not something the person typed. Parsers flatten a
 * tool-result block to the line `[Tool Result]`, so a row made only of those lines is one.
 */
export function isToolResultOnly(content: string): boolean {
  const lines = content
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  return lines.length > 0 && lines.every((l) => l === "[Tool Result]");
}

/** A row the person typed: a user row with text that is not only tool results. */
export function isTypedPrompt(row: WaitRow): boolean {
  if (row.type !== "user" || !row.content) return false;
  return row.content.trim() !== "" && !isToolResultOnly(row.content);
}

/** The value at fraction `q` of a sorted list (nearest rank), or null for an empty list. */
export function quantile(sorted: number[], q: number): number | null {
  if (sorted.length === 0) return null;
  const rank = Math.max(1, Math.ceil(q * sorted.length));
  return sorted[rank - 1] ?? null;
}

interface SessionTimes {
  agent: number[];
  wait: number[];
}

/** Turn and wait durations of one session's rows, already in time order. */
export function sessionTimes(rows: WaitRow[]): SessionTimes {
  const out: SessionTimes = { agent: [], wait: [] };
  let promptAt: number | undefined;
  let lastAssistantAt: number | undefined;
  for (const row of rows) {
    const at = row.timestamp ? Date.parse(row.timestamp) : NaN;
    if (Number.isNaN(at)) continue;
    if (isTypedPrompt(row)) {
      if (promptAt !== undefined && lastAssistantAt !== undefined && lastAssistantAt > promptAt) {
        out.agent.push(lastAssistantAt - promptAt);
        out.wait.push(at - lastAssistantAt);
      }
      promptAt = at;
      lastAssistantAt = undefined;
    } else if (row.type === "assistant") {
      lastAssistantAt = at;
    }
  }
  return out;
}

function summarize(sessions: SessionTimes[]): WaitSummary {
  const agent = sessions.flatMap((s) => s.agent);
  const wait = sessions.flatMap((s) => s.wait).sort((a, b) => a - b);
  return {
    sessions: sessions.filter((s) => s.wait.length > 0).length,
    turns: wait.length,
    agentMs: agent.reduce((n, d) => n + d, 0),
    waitMs: wait.reduce((n, d) => n + d, 0),
    waitMedianMs: quantile(wait, 0.5),
    waitP90Ms: quantile(wait, 0.9),
  };
}

/** Group rows by session, compute each session's turns, and sum them overall and per harness. */
export function computeWait(rows: WaitRow[]): WaitReport {
  const bySession = new Map<string, { harness: string; rows: WaitRow[] }>();
  for (const row of rows) {
    const entry = bySession.get(row.sessionId) ?? { harness: row.harness, rows: [] };
    entry.rows.push(row);
    bySession.set(row.sessionId, entry);
  }
  const all: SessionTimes[] = [];
  const perHarness = new Map<string, SessionTimes[]>();
  for (const { harness, rows: sessionRows } of bySession.values()) {
    const times = sessionTimes(sessionRows);
    all.push(times);
    perHarness.set(harness, [...(perHarness.get(harness) ?? []), times]);
  }
  const byHarness: Record<string, WaitSummary> = {};
  for (const [harness, times] of [...perHarness].sort(([a], [b]) => a.localeCompare(b))) {
    byHarness[harness] = summarize(times);
  }
  return { ...summarize(all), byHarness };
}

/**
 * Rows for the report: every user and assistant message with a timestamp, from sessions that
 * are not agent sidechains (a subagent's prompts come from an agent, not the person).
 */
export function readWaitRows(db: DatabaseSync): WaitRow[] {
  return db
    .prepare(
      `SELECT m.session_id AS sessionId, COALESCE(s.harness, 'claude-code') AS harness, m.type, m.content, m.timestamp
         FROM messages m LEFT JOIN sessions s ON s.session_id = m.session_id
        WHERE m.type IN ('user', 'assistant') AND m.timestamp IS NOT NULL
          AND COALESCE(s.is_agent_sidechain, 0) = 0
        ORDER BY m.session_id, m.timestamp, m.id`,
    )
    .all() as unknown as WaitRow[];
}
