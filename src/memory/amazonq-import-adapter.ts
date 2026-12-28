/**
 * Amazon Q Developer CLI transcript import adapter (modules plan, phase 4h).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads `conversations` from `data.sqlite3` read-only and
 * explicitly reports `supportsToolCapture: false`.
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

const AMAZONQ_SOURCE = "amazon-q";

type Obj = Record<string, unknown>;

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

function getAmazonQDb(override?: string): string {
  if (override) return override;
  return process.env.KIT_AMAZONQ_DB ?? join(dataLocalDir(), "amazon-q", "data.sqlite3");
}

function asObj(v: unknown): Obj | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined;
}

function userPrompt(user: unknown): string {
  const content = asObj(asObj(user)?.content);
  const variant = asObj(content?.Prompt) ?? asObj(content?.CancelledToolUses);
  return typeof variant?.prompt === "string" ? variant.prompt : "";
}

function assistantText(assistant: unknown): string {
  const msg = asObj(assistant);
  const variant = asObj(msg?.Response) ?? asObj(msg?.ToolUse);
  return typeof variant?.content === "string" ? variant.content : "";
}

function entryParts(entry: unknown): { user?: unknown; assistant?: unknown } {
  if (Array.isArray(entry)) return { user: entry[0], assistant: entry[1] };
  return asObj(entry) ?? {};
}

function stableUuid(sessionId: string, role: string, idx: number, text: string): string {
  const digest = createHash("sha256").update(`${role}\n${idx}\n${text}`).digest("hex").slice(0, 16);
  return `amazonq:${sessionId}:${digest}`;
}

function parseConversationRow(row: { key: string; value: string }): ImportedSessionBatch | null {
  const state = asObj(JSON.parse(row.value));
  const history = Array.isArray(state?.history) ? state.history : null;
  if (!history) return null;

  const sessionId = `amazon-q:${row.key}`;
  const batch: ImportedSessionBatch = {
    source: AMAZONQ_SOURCE,
    sessionId,
    project: row.key || undefined,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let idx = 0;
  for (const entry of history) {
    const { user, assistant } = entryParts(entry);
    const prompt = userPrompt(user).trim();
    if (prompt) {
      idx += 1;
      batch.messages.push({
        uuid: stableUuid(sessionId, "user", idx, prompt),
        sessionId,
        type: "user",
        role: "user",
        content: prompt,
        cwd: row.key || undefined,
      });
    }
    const reply = assistantText(assistant).trim();
    if (reply) {
      idx += 1;
      batch.messages.push({
        uuid: stableUuid(sessionId, "assistant", idx, reply),
        sessionId,
        type: "assistant",
        role: "assistant",
        content: reply,
        cwd: row.key || undefined,
      });
    }
  }
  return batch;
}

function queryConversations(
  src: DatabaseSync,
  dbPath: string,
):
  | { ok: true; rows: { key: string; value: string }[] }
  | { ok: false; result: ImportAdapterResult } {
  try {
    const rows = src.prepare("SELECT key, value FROM conversations").all() as unknown as {
      key: string;
      value: string;
    }[];
    return { ok: true, rows };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      result: { status: "unreadable", source: AMAZONQ_SOURCE, path: dbPath, reason },
    };
  }
}

function readAmazonQTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const dbPath = getAmazonQDb(opts.sourceDir);
  if (!existsSync(dbPath)) {
    return { status: "missing", source: AMAZONQ_SOURCE, path: dbPath };
  }
  let src: DatabaseSync;
  try {
    src = openSqlite(dbPath, { readOnly: true });
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: AMAZONQ_SOURCE, path: dbPath, reason };
  }
  try {
    const queried = queryConversations(src, dbPath);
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
        source: AMAZONQ_SOURCE,
        path: dbPath,
        reason: `no valid messages parsed across ${corruptLines} malformed row(s)`,
        corruptLines,
      };
    }
    return {
      status: "ok",
      source: AMAZONQ_SOURCE,
      path: dbPath,
      sessions,
      toolCaptureSupported: false,
      corruptLines,
    };
  } finally {
    src.close();
  }
}

export const amazonQImportAdapter: ImportAdapter = {
  source: AMAZONQ_SOURCE,
  supportsToolCapture: false,
  read: readAmazonQTranscripts,
};
