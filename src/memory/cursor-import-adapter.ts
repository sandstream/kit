/**
 * Cursor transcript import adapter (modules plan, phase 4d).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads `cursorDiskKV` from Cursor's `state.vscdb` read-only.
 * Explicitly reports `supportsToolCapture: false`.
 */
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

const CURSOR_SOURCE = "cursor";

interface Bubble {
  type?: number;
  text?: string;
}

function getCursorStateDb(overridePath?: string): string {
  if (overridePath) return overridePath;
  if (process.env.KIT_CURSOR_DB) return process.env.KIT_CURSOR_DB;
  const home = homedir();
  const sub = join("Cursor", "User", "globalStorage", "state.vscdb");
  switch (process.platform) {
    case "darwin":
      return join(home, "Library", "Application Support", sub);
    case "win32":
      return join(process.env.APPDATA ?? join(home, "AppData", "Roaming"), sub);
    default:
      return join(home, ".config", sub);
  }
}

function composerIdFromKey(key: string): string {
  return key.split(":")[1] ?? "unknown";
}

function getOrCreateBatch(
  bySession: Map<string, ImportedSessionBatch>,
  sessionId: string,
): ImportedSessionBatch {
  const existing = bySession.get(sessionId);
  if (existing) return existing;
  const created: ImportedSessionBatch = {
    source: CURSOR_SOURCE,
    sessionId,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  bySession.set(sessionId, created);
  return created;
}

function applyBubbleRow(
  bySession: Map<string, ImportedSessionBatch>,
  row: { key: string; value: string },
): "ok" | "skip" | "corrupt" {
  let bubble: Bubble;
  try {
    const parsed: unknown = JSON.parse(row.value);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "corrupt";
    bubble = parsed as Bubble;
  } catch {
    return "corrupt";
  }
  const role = bubble.type === 1 ? "user" : bubble.type === 2 ? "assistant" : null;
  const text = typeof bubble.text === "string" ? bubble.text : "";
  if (!role || !text) return "skip";
  const sessionId = `cursor:${composerIdFromKey(row.key)}`;
  const batch = getOrCreateBatch(bySession, sessionId);
  batch.messages.push({ uuid: row.key, sessionId, type: role, role, content: text });
  return "ok";
}

function queryBubbleRows(
  src: DatabaseSync,
  dbPath: string,
):
  | { ok: true; rows: { key: string; value: string }[] }
  | { ok: false; result: ImportAdapterResult } {
  try {
    const rows = src
      .prepare("SELECT key, value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%'")
      .all() as unknown as { key: string; value: string }[];
    return { ok: true, rows };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      result: { status: "unreadable", source: CURSOR_SOURCE, path: dbPath, reason },
    };
  }
}

function readCursorTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const dbPath = getCursorStateDb(opts.sourceDir);
  if (!existsSync(dbPath)) {
    return { status: "missing", source: CURSOR_SOURCE, path: dbPath };
  }

  let src: DatabaseSync;
  try {
    src = openSqlite(dbPath, { readOnly: true });
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: CURSOR_SOURCE, path: dbPath, reason };
  }

  try {
    const queried = queryBubbleRows(src, dbPath);
    if (!queried.ok) return queried.result;
    const bySession = new Map<string, ImportedSessionBatch>();
    let corruptLines = 0;
    for (const row of queried.rows) {
      if (applyBubbleRow(bySession, row) === "corrupt") corruptLines += 1;
    }
    const sessions = [...bySession.values()];
    const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
    if (totalMessages === 0 && corruptLines > 0) {
      return {
        status: "corrupt",
        source: CURSOR_SOURCE,
        path: dbPath,
        reason: `no valid messages parsed across ${corruptLines} malformed row(s)`,
        corruptLines,
      };
    }
    return {
      status: "ok",
      source: CURSOR_SOURCE,
      path: dbPath,
      sessions,
      toolCaptureSupported: false,
      corruptLines,
    };
  } finally {
    src.close();
  }
}

export const cursorImportAdapter: ImportAdapter = {
  source: CURSOR_SOURCE,
  supportsToolCapture: false,
  read: readCursorTranscripts,
};
