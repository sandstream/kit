/**
 * Gemini CLI transcript import adapter (modules plan, phase 4b).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reuses `getGeminiTmpDir` and `isGeminiSessionContext` from
 * `src/memory/gemini.ts`. Reports `supportsToolCapture: false` honestly because
 * Gemini logs/checkpoints in this format do not carry structured tool calls.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { getGeminiTmpDir, isGeminiSessionContext } from "./gemini.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const GEMINI_SOURCE = "gemini";

interface GeminiContent {
  role?: string;
  parts?: { text?: string }[];
}

interface LogEntry {
  sessionId?: string;
  messageId?: number;
  timestamp?: string;
  type?: string;
  message?: string;
}

function partsText(parts: { text?: string }[] | undefined): string {
  if (!Array.isArray(parts)) return "";
  return parts
    .map((p) => p?.text ?? "")
    .filter(Boolean)
    .join("\n");
}

function asHistory(parsed: unknown): GeminiContent[] | null {
  if (Array.isArray(parsed)) {
    const looksLikeContent = parsed.every(
      (x) => x !== null && typeof x === "object" && ("role" in x || "parts" in x),
    );
    return looksLikeContent ? (parsed as GeminiContent[]) : null;
  }
  if (parsed !== null && typeof parsed === "object") {
    const h = (parsed as Record<string, unknown>).history;
    if (Array.isArray(h)) return h as GeminiContent[];
  }
  return null;
}

function roleOf(raw: string | undefined): "user" | "assistant" {
  return raw === "user" ? "user" : "assistant";
}

function stableUuid(sessionId: string, key: string): string {
  const digest = createHash("sha256").update(key).digest("hex").slice(0, 16);
  return `gemini:${sessionId}:${digest}`;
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
): ImportedSessionBatch {
  const existing = bySession.get(sessionId);
  if (existing) return existing;
  const created: ImportedSessionBatch = {
    source: GEMINI_SOURCE,
    sessionId,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  bySession.set(sessionId, created);
  return created;
}

function appendLogEntry(
  bySession: Map<string, ImportedSessionBatch>,
  entry: LogEntry,
  fallbackName: string,
  idx: number,
): void {
  const text = typeof entry?.message === "string" ? entry.message : "";
  if (!text) return;
  const role = roleOf(entry.type);
  if (role === "user" && isGeminiSessionContext(text)) return;
  const sessionId = `gemini:${entry.sessionId ?? fallbackName}`;
  const batch = getOrCreateBatch(bySession, sessionId);
  batch.messages.push({
    uuid: stableUuid(sessionId, `log:${entry.messageId ?? idx}:${entry.timestamp ?? ""}:${text}`),
    sessionId,
    type: role,
    role,
    content: text,
    timestamp: entry.timestamp,
  });
  updateBounds(batch, entry.timestamp);
}

function parseLogsJson(filePath: string): ImportedSessionBatch[] {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (!Array.isArray(parsed)) {
    throw new Error("logs.json is not an array");
  }
  const bySession = new Map<string, ImportedSessionBatch>();
  const fallbackName = basename(filePath);
  let idx = 0;
  for (const entry of parsed as LogEntry[]) {
    idx += 1;
    appendLogEntry(bySession, entry, fallbackName, idx);
  }
  return [...bySession.values()];
}

function parseCheckpointJson(filePath: string): ImportedSessionBatch | null {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  const history = asHistory(parsed);
  if (!history) return null;
  const sessionId = `gemini:${basename(filePath, ".json")}`;
  const batch: ImportedSessionBatch = {
    source: GEMINI_SOURCE,
    sessionId,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let idx = 0;
  for (const item of history) {
    const text = partsText(item?.parts);
    if (!text) continue;
    const role = roleOf(item.role);
    if (role === "user" && isGeminiSessionContext(text)) continue;
    idx += 1;
    batch.messages.push({
      uuid: stableUuid(sessionId, `cp:${idx}:${role}:${text}`),
      sessionId,
      type: role,
      role,
      content: text,
    });
  }
  return batch;
}

function listGeminiJsonFiles(root: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(root)) {
    const dir = join(root, entry);
    if (!statSync(dir).isDirectory()) continue;
    for (const name of readdirSync(dir)) {
      if (name.endsWith(".json")) out.push(join(dir, name));
    }
  }
  return out;
}

function parseGeminiFile(filePath: string): ImportedSessionBatch[] {
  if (basename(filePath) === "logs.json") {
    return parseLogsJson(filePath);
  }
  const batch = parseCheckpointJson(filePath);
  return batch ? [batch] : [];
}

function readGeminiTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = opts.sourceDir ?? getGeminiTmpDir();
  if (!existsSync(root)) {
    return { status: "missing", source: GEMINI_SOURCE, path: root };
  }

  let files: string[];
  try {
    files = listGeminiJsonFiles(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: GEMINI_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptFiles = 0;
  for (const filePath of files) {
    try {
      sessions.push(...parseGeminiFile(filePath));
    } catch {
      corruptFiles += 1;
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptFiles > 0) {
    return {
      status: "corrupt",
      source: GEMINI_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptFiles} malformed json file(s)`,
      corruptLines: corruptFiles,
    };
  }

  return {
    status: "ok",
    source: GEMINI_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: false,
    corruptLines: corruptFiles,
  };
}

export const geminiImportAdapter: ImportAdapter = {
  source: GEMINI_SOURCE,
  supportsToolCapture: false,
  read: readGeminiTranscripts,
};
