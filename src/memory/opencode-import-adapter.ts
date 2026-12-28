/**
 * OpenCode session import adapter (modules plan, phase 4f).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Supports both the current `opencode.db` SQLite layout and the
 * legacy `storage/` JSON tree. Explicitly reports `supportsToolCapture: false`.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openSqlite } from "../utils/sqlite.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const OPENCODE_SOURCE = "opencode";

interface MsgInfo {
  sessionId: string;
  role: "user" | "assistant";
  timestamp?: string;
}

function getOpenCodeDataDir(overrideDir?: string): string {
  return (
    overrideDir ??
    process.env.KIT_OPENCODE_DIR ??
    process.env.OPENCODE_DATA_DIR ??
    join(homedir(), ".local", "share", "opencode")
  );
}

function timeOf(obj: Record<string, unknown>): string | undefined {
  const time = obj.time;
  const raw =
    time && typeof time === "object" ? (time as Record<string, unknown>).created : obj.time_created;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return new Date(raw).toISOString();
  }
  return typeof raw === "string" && raw ? raw : undefined;
}

function updateBounds(batch: ImportedSessionBatch, timestamp: string | undefined): void {
  if (!timestamp) return;
  if (!batch.firstMessageAt || timestamp < batch.firstMessageAt) {
    batch.firstMessageAt = timestamp;
  }
  if (!batch.lastMessageAt || timestamp > batch.lastMessageAt) {
    batch.lastMessageAt = timestamp;
  }
}

function getOrCreateBatch(
  bySession: Map<string, ImportedSessionBatch>,
  sessionId: string,
  project?: string,
): ImportedSessionBatch {
  const existing = bySession.get(sessionId);
  if (existing) return existing;
  const created: ImportedSessionBatch = {
    source: OPENCODE_SOURCE,
    sessionId,
    project,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  bySession.set(sessionId, created);
  return created;
}

function collectPartsFromDb(src: DatabaseSync): {
  texts: Map<string, string[]>;
  corruptLines: number;
} {
  const texts = new Map<string, string[]>();
  let corruptLines = 0;
  const rows = src.prepare("SELECT message_id, data FROM part").all() as unknown as {
    message_id: string;
    data: string;
  }[];
  for (const row of rows) {
    let parsed: Record<string, unknown>;
    try {
      const obj: unknown = JSON.parse(row.data);
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        corruptLines += 1;
        continue;
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      corruptLines += 1;
      continue;
    }
    if (parsed.type === "text" && typeof parsed.text === "string" && parsed.text) {
      const list = texts.get(row.message_id) ?? [];
      list.push(parsed.text);
      texts.set(row.message_id, list);
    }
  }
  return { texts, corruptLines };
}

function finalizeResult(
  path: string,
  bySession: Map<string, ImportedSessionBatch>,
  corruptLines: number,
  unit: string,
): ImportAdapterResult {
  const sessions = [...bySession.values()];
  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: OPENCODE_SOURCE,
      path,
      reason: `no valid messages parsed across ${corruptLines} malformed ${unit}(s)`,
      corruptLines,
    };
  }
  return {
    status: "ok",
    source: OPENCODE_SOURCE,
    path,
    sessions,
    toolCaptureSupported: false,
    corruptLines,
  };
}

function appendDbMessageRow(
  bySession: Map<string, ImportedSessionBatch>,
  texts: Map<string, string[]>,
  row: { id: string; session_id: string; time_created?: number; data: string },
): boolean {
  let data: Record<string, unknown>;
  try {
    data = JSON.parse(row.data) as Record<string, unknown>;
  } catch {
    return false;
  }
  const role = data.role === "user" ? "user" : data.role === "assistant" ? "assistant" : null;
  const content = (texts.get(row.id) ?? []).join("\n").trim();
  if (!role || !content) return true;
  const sessionId = `opencode:${row.session_id}`;
  const batch = getOrCreateBatch(bySession, sessionId);
  const timestamp =
    typeof row.time_created === "number" ? new Date(row.time_created).toISOString() : undefined;
  batch.messages.push({
    uuid: `opencode:${row.session_id}:${row.id}`,
    sessionId,
    type: role,
    role,
    content,
    timestamp,
  });
  updateBounds(batch, timestamp);
  return true;
}

function readOpenCodeDb(dbPath: string): ImportAdapterResult {
  let src: DatabaseSync;
  try {
    src = openSqlite(dbPath, { readOnly: true });
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: OPENCODE_SOURCE, path: dbPath, reason };
  }

  try {
    const sessionRows = src.prepare("SELECT id, directory FROM session").all() as unknown as {
      id: string;
      directory?: string;
    }[];
    const msgRows = src
      .prepare("SELECT id, session_id, time_created, data FROM message")
      .all() as unknown as {
      id: string;
      session_id: string;
      time_created?: number;
      data: string;
    }[];
    const { texts, corruptLines: partCorrupt } = collectPartsFromDb(src);

    const bySession = new Map<string, ImportedSessionBatch>();
    for (const s of sessionRows) {
      getOrCreateBatch(bySession, `opencode:${s.id}`, s.directory || undefined);
    }

    let corruptLines = partCorrupt;
    for (const row of msgRows) {
      if (!appendDbMessageRow(bySession, texts, row)) corruptLines += 1;
    }
    return finalizeResult(dbPath, bySession, corruptLines, "record");
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: OPENCODE_SOURCE, path: dbPath, reason };
  } finally {
    src.close();
  }
}

function collectJsonFiles(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectJsonFiles(full, out);
    else if (entry.isFile() && entry.name.endsWith(".json")) out.push(full);
  }
  return out;
}

function readJsonRecord(filePath: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function loadStorageSessions(
  storageDir: string,
  bySession: Map<string, ImportedSessionBatch>,
): number {
  let corrupt = 0;
  for (const f of collectJsonFiles(join(storageDir, "session"))) {
    const rec = readJsonRecord(f);
    if (!rec) {
      corrupt += 1;
      continue;
    }
    const id = typeof rec.id === "string" ? rec.id : basename(f, ".json");
    const dir = typeof rec.directory === "string" ? rec.directory : undefined;
    getOrCreateBatch(bySession, `opencode:${id}`, dir);
  }
  return corrupt;
}

function loadStorageMessages(storageDir: string, msgMap: Map<string, MsgInfo>): number {
  let corrupt = 0;
  for (const f of collectJsonFiles(join(storageDir, "message"))) {
    const rec = readJsonRecord(f);
    if (!rec) {
      corrupt += 1;
      continue;
    }
    const id = typeof rec.id === "string" ? rec.id : basename(f, ".json");
    const sessionId = typeof rec.sessionID === "string" ? rec.sessionID : "";
    const role = rec.role === "user" ? "user" : rec.role === "assistant" ? "assistant" : null;
    if (!sessionId || !role) continue;
    msgMap.set(id, { sessionId, role, timestamp: timeOf(rec) });
  }
  return corrupt;
}

function loadStorageParts(storageDir: string, textMap: Map<string, string[]>): number {
  let corrupt = 0;
  for (const f of collectJsonFiles(join(storageDir, "part"))) {
    const rec = readJsonRecord(f);
    if (!rec) {
      corrupt += 1;
      continue;
    }
    if (rec.type === "text" && typeof rec.messageID === "string" && typeof rec.text === "string") {
      const list = textMap.get(rec.messageID) ?? [];
      list.push(rec.text);
      textMap.set(rec.messageID, list);
    }
  }
  return corrupt;
}

function readOpenCodeStorage(storageDir: string): ImportAdapterResult {
  const bySession = new Map<string, ImportedSessionBatch>();
  const msgMap = new Map<string, MsgInfo>();
  const textMap = new Map<string, string[]>();
  const corruptLines =
    loadStorageSessions(storageDir, bySession) +
    loadStorageMessages(storageDir, msgMap) +
    loadStorageParts(storageDir, textMap);

  for (const [msgId, info] of msgMap) {
    const content = (textMap.get(msgId) ?? []).join("\n").trim();
    if (!content) continue;
    const sessionId = `opencode:${info.sessionId}`;
    const batch = getOrCreateBatch(bySession, sessionId);
    batch.messages.push({
      uuid: `opencode:${info.sessionId}:${msgId}`,
      sessionId,
      type: info.role,
      role: info.role,
      content,
      timestamp: info.timestamp,
    });
    updateBounds(batch, info.timestamp);
  }
  return finalizeResult(storageDir, bySession, corruptLines, "file");
}

function readOpenCodeTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const dataDir = getOpenCodeDataDir(opts.sourceDir);
  const dbPath = join(dataDir, "opencode.db");
  if (existsSync(dbPath)) return readOpenCodeDb(dbPath);
  const storageDir = join(dataDir, "storage");
  if (existsSync(storageDir)) return readOpenCodeStorage(storageDir);
  if (existsSync(dataDir)) {
    return {
      status: "ok",
      source: OPENCODE_SOURCE,
      path: dataDir,
      sessions: [],
      toolCaptureSupported: false,
      corruptLines: 0,
    };
  }
  return { status: "missing", source: OPENCODE_SOURCE, path: dataDir };
}

export const openCodeImportAdapter: ImportAdapter = {
  source: OPENCODE_SOURCE,
  supportsToolCapture: false,
  read: readOpenCodeTranscripts,
};
