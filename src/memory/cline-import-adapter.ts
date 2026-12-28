/**
 * Cline transcript import adapter (modules plan, phase 4e).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reuses `isClineEnvironmentDetails` from `src/memory/cline.ts`.
 * Explicitly reports `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { isClineEnvironmentDetails } from "./cline.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const CLINE_SOURCE = "cline";

interface AnthropicBlock {
  type?: string;
  text?: string;
}

interface ClineMessage {
  role?: string;
  content?: string | AnthropicBlock[];
}

function vscodeGlobalStorage(): string {
  const home = homedir();
  switch (process.platform) {
    case "darwin":
      return join(home, "Library", "Application Support", "Code", "User", "globalStorage");
    case "win32":
      return join(
        process.env.APPDATA ?? join(home, "AppData", "Roaming"),
        "Code",
        "User",
        "globalStorage",
      );
    default:
      return join(home, ".config", "Code", "User", "globalStorage");
  }
}

function getClineTasksDir(overrideDir?: string): string {
  if (overrideDir) return overrideDir;
  const base = process.env.KIT_CLINE_DIR ?? join(vscodeGlobalStorage(), "saoudrizwan.claude-dev");
  return join(base, "tasks");
}

function textOf(content: string | AnthropicBlock[] | undefined): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((b) =>
      b?.type === "text" && !isClineEnvironmentDetails(b.text ?? "") ? (b.text ?? "") : "",
    )
    .filter(Boolean)
    .join("\n");
}

function stableUuid(sessionId: string, ordinal: number, role: string, text: string): string {
  const digest = createHash("sha256")
    .update(`${role}\n${ordinal}\n${text}`)
    .digest("hex")
    .slice(0, 16);
  return `cline:${sessionId}:${digest}`;
}

function parseTaskFile(taskId: string, filePath: string): ImportedSessionBatch {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (!Array.isArray(parsed)) {
    throw new Error("api_conversation_history.json is not an array");
  }
  const sessionId = `cline:${taskId}`;
  const batch: ImportedSessionBatch = {
    source: CLINE_SOURCE,
    sessionId,
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let ordinal = 0;
  for (const msg of parsed as ClineMessage[]) {
    const role = msg?.role === "user" ? "user" : msg?.role === "assistant" ? "assistant" : null;
    if (!role) continue;
    const text = textOf(msg.content).trim();
    if (!text) continue;
    ordinal += 1;
    batch.messages.push({
      uuid: stableUuid(sessionId, ordinal, role, text),
      sessionId,
      type: role,
      role,
      content: text,
    });
  }
  return batch;
}

function listTaskFiles(root: string): { taskId: string; filePath: string }[] {
  const out: { taskId: string; filePath: string }[] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const filePath = join(root, entry.name, "api_conversation_history.json");
    if (existsSync(filePath)) out.push({ taskId: entry.name, filePath });
  }
  return out;
}

function readClineTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = getClineTasksDir(opts.sourceDir);
  if (!existsSync(root)) {
    return { status: "missing", source: CLINE_SOURCE, path: root };
  }

  let tasks: { taskId: string; filePath: string }[];
  try {
    tasks = listTaskFiles(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: CLINE_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptFiles = 0;
  for (const { taskId, filePath } of tasks) {
    try {
      sessions.push(parseTaskFile(taskId, filePath));
    } catch {
      corruptFiles += 1;
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptFiles > 0) {
    return {
      status: "corrupt",
      source: CLINE_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptFiles} malformed task file(s)`,
      corruptLines: corruptFiles,
    };
  }

  return {
    status: "ok",
    source: CLINE_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: false,
    corruptLines: corruptFiles,
  };
}

export const clineImportAdapter: ImportAdapter = {
  source: CLINE_SOURCE,
  supportsToolCapture: false,
  read: readClineTranscripts,
};
