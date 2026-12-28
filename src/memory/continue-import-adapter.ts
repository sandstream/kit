/**
 * Continue.dev transcript import adapter (modules plan, phase 4i).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads `~/.continue/sessions/*.json` (skipping `sessions.json`),
 * preserves `workspaceDirectory` as cwd/project, and explicitly reports
 * `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const CONTINUE_SOURCE = "continue";

interface ContinuePart {
  type?: string;
  text?: string;
}

interface ContinueMessage {
  role?: string;
  content?: string | ContinuePart[];
}

interface ContinueHistoryItem {
  message?: ContinueMessage;
}

interface ContinueSession {
  sessionId?: string;
  workspaceDirectory?: string;
  history?: ContinueHistoryItem[];
}

function getContinueSessionsDir(override?: string): string {
  if (override) return override;
  const base = process.env.KIT_CONTINUE_DIR ?? join(homedir(), ".continue");
  return join(base, "sessions");
}

function contentText(content: string | ContinuePart[] | undefined): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((p) => (p?.type === "text" ? (p.text ?? "") : ""))
    .filter(Boolean)
    .join("\n");
}

function stableUuid(sessionId: string, role: string, idx: number, text: string): string {
  const digest = createHash("sha256").update(`${role}\n${idx}\n${text}`).digest("hex").slice(0, 16);
  return `continue:${sessionId}:${digest}`;
}

function roleOf(raw: string | undefined): "user" | "assistant" | null {
  if (raw === "user") return "user";
  return raw === "assistant" ? "assistant" : null;
}

function appendHistoryItem(
  batch: ImportedSessionBatch,
  item: ContinueHistoryItem,
  cwd: string | undefined,
  idx: number,
): boolean {
  const role = roleOf(item?.message?.role);
  if (!role) return false;
  const text = contentText(item?.message?.content).trim();
  if (!text) return false;
  batch.messages.push({
    uuid: stableUuid(batch.sessionId, role, idx, text),
    sessionId: batch.sessionId,
    type: role,
    role,
    content: text,
    cwd,
  });
  return true;
}

function parseSessionFile(filePath: string): ImportedSessionBatch | null {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const session = parsed as ContinueSession;
  if (!Array.isArray(session.history)) return null;

  const id = session.sessionId ?? basename(filePath, ".json");
  const cwd = session.workspaceDirectory || undefined;
  const batch: ImportedSessionBatch = {
    source: CONTINUE_SOURCE,
    sessionId: `continue:${id}`,
    project: cwd ? basename(cwd) : undefined,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let idx = 0;
  for (const item of session.history) {
    if (appendHistoryItem(batch, item, cwd, idx + 1)) idx += 1;
  }
  return batch;
}

function readContinueTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = getContinueSessionsDir(opts.sourceDir);
  if (!existsSync(root)) {
    return { status: "missing", source: CONTINUE_SOURCE, path: root };
  }
  let files: string[];
  try {
    files = readdirSync(root)
      .filter((name) => name.endsWith(".json") && name !== "sessions.json")
      .map((name) => join(root, name));
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: CONTINUE_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptLines = 0;
  for (const filePath of files) {
    try {
      const batch = parseSessionFile(filePath);
      if (batch) sessions.push(batch);
    } catch {
      corruptLines += 1;
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: CONTINUE_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptLines} malformed file(s)`,
      corruptLines,
    };
  }
  return {
    status: "ok",
    source: CONTINUE_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: false,
    corruptLines,
  };
}

export const continueImportAdapter: ImportAdapter = {
  source: CONTINUE_SOURCE,
  supportsToolCapture: false,
  read: readContinueTranscripts,
};
