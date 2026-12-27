/**
 * Claude Code transcript import adapter (modules plan, phase 3a).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reuses the existing parser helpers so message text and tool
 * input extraction stay identical to `indexClaudeTranscripts`.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import type { Content } from "./content.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedMessageRecord,
  ImportedSessionBatch,
  ImportedToolRecord,
  ImportReadOptions,
} from "./import-contract.js";
import {
  extractText,
  extractToolUses,
  getClaudeProjectsDir,
  isClaudeInjectedUserRecord,
} from "./parser.js";

const CLAUDE_SOURCE = "claude-code";

interface RawClaudeRecord {
  type?: string;
  uuid?: string;
  sessionId?: string;
  parentUuid?: string;
  timestamp?: string;
  cwd?: string;
  gitBranch?: string;
  version?: string;
  isSidechain?: boolean;
  isMeta?: boolean;
  isCompactSummary?: boolean;
  promptSource?: string;
  turnOrigin?: string;
  message?: {
    role?: string;
    content?: Content;
    model?: string;
  };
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

function isIndexableRecord(
  rec: RawClaudeRecord,
  text: string,
): rec is RawClaudeRecord & {
  uuid: string;
  type: string;
} {
  if (!rec.uuid || (rec.type !== "user" && rec.type !== "assistant")) return false;
  if (rec.type === "user" && isClaudeInjectedUserRecord(rec, text)) return false;
  return true;
}

function appendParsedRecord(
  batch: ImportedSessionBatch,
  rec: RawClaudeRecord,
  seenUuids: Set<string>,
): void {
  const content = rec.message?.content;
  const text = extractText(content);
  if (!isIndexableRecord(rec, text)) return;
  if (seenUuids.has(rec.uuid)) return;
  seenUuids.add(rec.uuid);

  const sessionId = rec.sessionId ?? batch.sessionId;
  const msg: ImportedMessageRecord = {
    uuid: rec.uuid,
    sessionId,
    parentUuid: rec.parentUuid,
    type: rec.type,
    role: rec.message?.role,
    content: text || undefined,
    model: rec.message?.model,
    timestamp: rec.timestamp,
    cwd: rec.cwd,
    gitBranch: rec.gitBranch,
    version: rec.version,
    isSidechain: rec.isSidechain,
  };
  batch.messages.push(msg);
  updateBounds(batch, rec.timestamp);

  for (const tool of extractToolUses(content)) {
    const recTool: ImportedToolRecord = {
      messageUuid: rec.uuid,
      sessionId,
      toolName: tool.name,
      toolInput: tool.input,
      timestamp: rec.timestamp,
    };
    batch.tools.push(recTool);
  }
}

function parseSessionFile(filePath: string, project: string): ImportedSessionBatch {
  const sessionId = basename(filePath, ".jsonl");
  const batch: ImportedSessionBatch = {
    source: CLAUDE_SOURCE,
    sessionId,
    project,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  const seenUuids = new Set<string>();
  const raw = readFileSync(filePath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let rec: RawClaudeRecord;
    try {
      rec = JSON.parse(trimmed) as RawClaudeRecord;
    } catch {
      batch.corruptLines += 1;
      continue;
    }
    if (!rec || typeof rec !== "object") {
      batch.corruptLines += 1;
      continue;
    }
    appendParsedRecord(batch, rec, seenUuids);
  }
  return batch;
}

function listProjectTranscripts(root: string): { project: string; filePath: string }[] {
  const files: { project: string; filePath: string }[] = [];
  for (const entry of readdirSync(root)) {
    const dir = join(root, entry);
    if (!statSync(dir).isDirectory()) continue;
    for (const name of readdirSync(dir)) {
      if (!name.endsWith(".jsonl")) continue;
      files.push({ project: entry, filePath: join(dir, name) });
    }
  }
  return files;
}

function readClaudeTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = opts.sourceDir ?? getClaudeProjectsDir();
  if (!existsSync(root)) {
    return { status: "missing", source: CLAUDE_SOURCE, path: root };
  }

  let files: { project: string; filePath: string }[];
  try {
    files = listProjectTranscripts(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: CLAUDE_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptLines = 0;
  for (const { project, filePath } of files) {
    try {
      const batch = parseSessionFile(filePath, project);
      corruptLines += batch.corruptLines;
      sessions.push(batch);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return { status: "unreadable", source: CLAUDE_SOURCE, path: filePath, reason };
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: CLAUDE_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptLines} malformed line(s)`,
      corruptLines,
    };
  }

  return {
    status: "ok",
    source: CLAUDE_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: true,
    corruptLines,
  };
}

export const claudeImportAdapter: ImportAdapter = {
  source: CLAUDE_SOURCE,
  supportsToolCapture: true,
  read: readClaudeTranscripts,
};
