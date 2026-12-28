/**
 * Aider chat-history import adapter (modules plan, phase 4g).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Parses `.aider.chat.history.md` markdown deterministically
 * and explicitly reports `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const AIDER_SOURCE = "aider";

type Role = "user" | "assistant";

interface ParseState {
  file: string;
  cwd: string;
  sessions: ImportedSessionBatch[];
  current: ImportedSessionBatch | null;
  role: Role | null;
  buf: string[];
  msgIdx: number;
}

function getAiderHistoryFile(override?: string): string {
  if (override) return override;
  return (
    process.env.KIT_AIDER_HISTORY ??
    process.env.AIDER_CHAT_HISTORY_FILE ??
    resolve(process.cwd(), ".aider.chat.history.md")
  );
}

function ensureSession(state: ParseState): ImportedSessionBatch {
  if (state.current) return state.current;
  const sessionId = `aider:${state.file}:${state.sessions.length}`;
  const batch: ImportedSessionBatch = {
    source: AIDER_SOURCE,
    sessionId,
    project: state.cwd,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  state.sessions.push(batch);
  state.current = batch;
  state.msgIdx = 0;
  return batch;
}

function flushTurn(state: ParseState): void {
  if (state.role && state.buf.length > 0) {
    const content = state.buf.join("\n").trim();
    if (content) {
      const batch = ensureSession(state);
      const digest = createHash("sha256")
        .update(`${state.role}\n${state.msgIdx}\n${content}`)
        .digest("hex")
        .slice(0, 16);
      batch.messages.push({
        uuid: `aider:${batch.sessionId}:${digest}`,
        sessionId: batch.sessionId,
        type: state.role,
        role: state.role,
        content,
        cwd: state.cwd,
      });
      state.msgIdx += 1;
    }
  }
  state.buf = [];
  state.role = null;
}

function consumeLine(state: ParseState, line: string): void {
  if (/^# aider chat started at/.test(line)) {
    flushTurn(state);
    state.current = null;
    ensureSession(state);
    return;
  }
  if (line.startsWith("#### ") || line === "####") {
    if (state.role !== "user") {
      flushTurn(state);
      state.role = "user";
    }
    state.buf.push(line.slice(line === "####" ? 4 : 5));
    return;
  }
  if (line.startsWith("> ")) return;
  if (!line.trim()) {
    if (state.buf.length > 0) state.buf.push("");
    return;
  }
  if (state.role !== "assistant") {
    flushTurn(state);
    state.role = "assistant";
  }
  state.buf.push(line);
}

function readAiderTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const file = getAiderHistoryFile(opts.sourceDir);
  if (!existsSync(file)) {
    return { status: "missing", source: AIDER_SOURCE, path: file };
  }
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: AIDER_SOURCE, path: file, reason };
  }

  const state: ParseState = {
    file,
    cwd: dirname(file),
    sessions: [],
    current: null,
    role: null,
    buf: [],
    msgIdx: 0,
  };
  for (const line of raw.split(/\r?\n/)) {
    consumeLine(state, line);
  }
  flushTurn(state);

  return {
    status: "ok",
    source: AIDER_SOURCE,
    path: file,
    sessions: state.sessions,
    toolCaptureSupported: false,
    corruptLines: 0,
  };
}

export const aiderImportAdapter: ImportAdapter = {
  source: AIDER_SOURCE,
  supportsToolCapture: false,
  read: readAiderTranscripts,
};
