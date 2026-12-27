/**
 * Codex CLI transcript import adapter (modules plan, phase 3b).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Preserves message-turn parsing and explicitly reports
 * `supportsToolCapture: false` until wrapper/nested tool capture is unified
 * behind the same contract.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import { isCodexInjectedUserText } from "./codex.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const CODEX_SOURCE = "codex";

interface CodexLine {
  timestamp?: string;
  type?: string;
  payload?: Record<string, unknown>;
}

interface ContentBlock {
  type?: string;
  text?: string;
}

function getCodexSessionsDir(): string {
  const base = process.env.KIT_CODEX_DIR ?? join(homedir(), ".codex");
  return join(base, "sessions");
}

function textOf(content: unknown): string {
  if (!Array.isArray(content)) return "";
  return (content as ContentBlock[])
    .map((block) =>
      block?.type === "input_text" || block?.type === "output_text" || block?.type === "text"
        ? (block.text ?? "")
        : "",
    )
    .filter(Boolean)
    .join("\n");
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

function stableMessageUuid(
  sessionId: string,
  role: string,
  timestamp: string | undefined,
  text: string,
  ordinal: number,
): string {
  const digest = createHash("sha256")
    .update(`${role}\n${timestamp ?? ""}\n${ordinal}\n${text}`)
    .digest("hex")
    .slice(0, 16);
  return `codex:${sessionId}:${digest}`;
}

function collectRolloutFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      collectRolloutFiles(full, out);
    } else if (
      entry.isFile() &&
      entry.name.startsWith("rollout-") &&
      entry.name.endsWith(".jsonl")
    ) {
      out.push(full);
    }
  }
  return out;
}

function applySessionMeta(
  batch: ImportedSessionBatch,
  payload: Record<string, unknown>,
  state: { cwd?: string; ordinal: number },
): void {
  if (typeof payload.id === "string" && payload.id) batch.sessionId = payload.id;
  if (typeof payload.cwd === "string" && payload.cwd) {
    state.cwd = payload.cwd;
    batch.project = payload.cwd;
  }
}

function applyCodexRecord(
  batch: ImportedSessionBatch,
  line: CodexLine,
  seenUuids: Set<string>,
  state: { cwd?: string; ordinal: number },
): void {
  const payload = line.payload;
  if (!payload) return;
  if (line.type === "session_meta") {
    applySessionMeta(batch, payload, state);
    return;
  }
  if (line.type !== "response_item" || payload.type !== "message") return;
  const role = payload.role;
  if (role !== "user" && role !== "assistant") return;

  const text = textOf(payload.content);
  if (!text || (role === "user" && isCodexInjectedUserText(text))) return;

  state.ordinal += 1;
  const uuid = stableMessageUuid(batch.sessionId, role, line.timestamp, text, state.ordinal);
  if (seenUuids.has(uuid)) return;
  seenUuids.add(uuid);

  batch.messages.push({
    uuid,
    sessionId: batch.sessionId,
    type: role,
    role,
    content: text,
    timestamp: line.timestamp,
    cwd: state.cwd,
  });
  updateBounds(batch, line.timestamp);
}

function parseRolloutFile(filePath: string): ImportedSessionBatch {
  const batch: ImportedSessionBatch = {
    source: CODEX_SOURCE,
    sessionId: basename(filePath, ".jsonl"),
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  const seenUuids = new Set<string>();
  const state: { cwd?: string; ordinal: number } = { ordinal: 0 };
  const raw = readFileSync(filePath, "utf8");

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    let parsed: CodexLine;
    try {
      parsed = JSON.parse(trimmed) as CodexLine;
    } catch {
      batch.corruptLines += 1;
      continue;
    }
    if (!parsed || typeof parsed !== "object") {
      batch.corruptLines += 1;
      continue;
    }
    applyCodexRecord(batch, parsed, seenUuids, state);
  }
  return batch;
}

function readCodexTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = opts.sourceDir ?? getCodexSessionsDir();
  if (!existsSync(root)) {
    return { status: "missing", source: CODEX_SOURCE, path: root };
  }

  let files: string[];
  try {
    files = collectRolloutFiles(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: CODEX_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptLines = 0;
  for (const filePath of files) {
    try {
      const batch = parseRolloutFile(filePath);
      corruptLines += batch.corruptLines;
      sessions.push(batch);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return { status: "unreadable", source: CODEX_SOURCE, path: filePath, reason };
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: CODEX_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptLines} malformed line(s)`,
      corruptLines,
    };
  }

  return {
    status: "ok",
    source: CODEX_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: false,
    corruptLines,
  };
}

export const codexImportAdapter: ImportAdapter = {
  source: CODEX_SOURCE,
  supportsToolCapture: false,
  read: readCodexTranscripts,
};
