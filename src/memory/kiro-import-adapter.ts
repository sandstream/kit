/**
 * AWS Kiro CLI transcript import adapter (modules plan, phase 4k).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads `conversations_v2` (or the older `conversations`) from
 * `kiro-cli/data.sqlite3` read-only and explicitly reports
 * `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openSqlite } from "../utils/sqlite.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const KIRO_SOURCE = "kiro";

interface HistoryEntry {
  user?: unknown;
  assistant?: unknown;
}

interface ConversationState {
  history?: HistoryEntry[];
}

function dataLocalDir(): string {
  const home = homedir();
  switch (process.platform) {
    case "darwin":
      return join(home, "Library", "Application Support");
    case "win32":
      return process.env.LOCALAPPDATA ?? join(home, "AppData", "Local");
    default:
      return process.env.XDG_DATA_HOME ?? join(home, ".local", "share");
  }
}

function getKiroDb(override?: string): string {
  if (override) return override;
  return process.env.KIT_KIRO_DB ?? join(dataLocalDir(), "kiro-cli", "data.sqlite3");
}

function extractNestedText(obj: Record<string, unknown>, depth: number): string {
  for (const field of ["content", "text", "prompt"]) {
    const v = obj[field];
    if (typeof v === "string" && v.trim()) return v;
    if (v && typeof v === "object") {
      const nested = textOf(v, depth + 1);
      if (nested) return nested;
    }
  }
  return "";
}

function textOf(node: unknown, depth = 0): string {
  if (typeof node === "string") return node;
  if (depth > 3 || node === null || typeof node !== "object") return "";
  if (Array.isArray(node)) {
    return node
      .map((n) => textOf(n, depth + 1))
      .filter(Boolean)
      .join("\n");
  }
  return extractNestedText(node as Record<string, unknown>, depth);
}

function stableUuid(sessionId: string, role: string, idx: number, text: string): string {
  const digest = createHash("sha256").update(`${role}\n${idx}\n${text}`).digest("hex").slice(0, 16);
  return `kiro:${sessionId}:${digest}`;
}

function pushMessage(
  batch: ImportedSessionBatch,
  role: "user" | "assistant",
  rawText: string,
  cwd: string | undefined,
): void {
  const text = rawText.trim();
  if (!text) return;
  const idx = batch.messages.length + 1;
  batch.messages.push({
    uuid: stableUuid(batch.sessionId, role, idx, text),
    sessionId: batch.sessionId,
    type: role,
    role,
    content: text,
    cwd,
  });
}

function parseConversationRow(row: { key: string; value: string }): ImportedSessionBatch | null {
  const state = JSON.parse(row.value) as ConversationState;
  if (!Array.isArray(state?.history)) return null;
  const cwd = row.key || undefined;
  const batch: ImportedSessionBatch = {
    source: KIRO_SOURCE,
    sessionId: `kiro:${row.key}`,
    project: cwd,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  for (const entry of state.history) {
    pushMessage(batch, "user", textOf(entry?.user), cwd);
    pushMessage(batch, "assistant", textOf(entry?.assistant), cwd);
  }
  return batch;
}

function queryKiroRows(
  src: DatabaseSync,
  dbPath: string,
):
  | { ok: true; rows: { key: string; value: string }[] }
  | { ok: false; result: ImportAdapterResult } {
  for (const table of ["conversations_v2", "conversations"]) {
    try {
      const rows = src.prepare(`SELECT key, value FROM ${table}`).all() as unknown as {
        key: string;
        value: string;
      }[];
      return { ok: true, rows };
    } catch {
      continue;
    }
  }
  return {
    ok: false,
    result: {
      status: "unreadable",
      source: KIRO_SOURCE,
      path: dbPath,
      reason: "neither conversations nor conversations_v2 table could be read",
    },
  };
}

function readKiroTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const dbPath = getKiroDb(opts.sourceDir);
  if (!existsSync(dbPath)) {
    return { status: "missing", source: KIRO_SOURCE, path: dbPath };
  }
  let src: DatabaseSync;
  try {
    src = openSqlite(dbPath, { readOnly: true });
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: KIRO_SOURCE, path: dbPath, reason };
  }
  try {
    const queried = queryKiroRows(src, dbPath);
    if (!queried.ok) return queried.result;
    const sessions: ImportedSessionBatch[] = [];
    let corruptLines = 0;
    for (const row of queried.rows) {
      try {
        const batch = parseConversationRow(row);
        if (batch) sessions.push(batch);
      } catch {
        corruptLines += 1;
      }
    }
    const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
    if (totalMessages === 0 && corruptLines > 0) {
      return {
        status: "corrupt",
        source: KIRO_SOURCE,
        path: dbPath,
        reason: `no valid messages parsed across ${corruptLines} malformed row(s)`,
        corruptLines,
      };
    }
    return {
      status: "ok",
      source: KIRO_SOURCE,
      path: dbPath,
      sessions,
      toolCaptureSupported: false,
      corruptLines,
    };
  } finally {
    src.close();
  }
}

export const kiroImportAdapter: ImportAdapter = {
  source: KIRO_SOURCE,
  supportsToolCapture: false,
  read: readKiroTranscripts,
};
