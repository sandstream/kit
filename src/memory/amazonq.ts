/**
 * kit memory — Amazon Q Developer CLI transcript parser (multi-harness).
 *
 * The `q chat` CLI persists conversations in a SQLite DB at
 * <data_local_dir>/amazon-q/data.sqlite3 (paths + schema verified against the
 * aws/amazon-q-developer-cli source). Table `conversations (key TEXT PRIMARY
 * KEY, value TEXT)`: `key` is the working-directory path the chat ran in,
 * `value` is a JSON-serialized ConversationState:
 *
 *   { history: [{ user: UserMessage, assistant: AssistantMessage, ... }],
 *     transcript: [String] }
 *
 * We index the structured `history` user/assistant turns (project-scoped via the
 * key path), tag harness="amazon-q", and synthesize stable uuids. Read-only,
 * idempotent, fail-safe, no model calls.
 *
 * Message shapes (crates/chat-cli/src/cli/chat/message.rs, 15cc8f3c). Both enums
 * have no serde attribute, so serde tags them externally:
 *
 *   user:      { additional_context, env_context, timestamp, images,
 *                content: { Prompt: { prompt } }
 *                       | { CancelledToolUses: { prompt: string|null, tool_use_results } }
 *                       | { ToolUseResults: { tool_use_results } } }
 *   assistant: { Response: { message_id, content } }
 *            | { ToolUse: { message_id, content, tool_uses } }
 *
 * Only the typed `prompt` is the person's words. `additional_context` (context
 * files, hook output), `env_context` and tool results are written by the
 * harness and are never stored as role user. A history entry is
 * `{ user, assistant, request_metadata }` since 398a011e (2025-07-22) and the
 * tuple `[user, assistant]` from 99fe1dbc (2025-05-12, persistence) until then.
 * An unknown variant yields no text rather than wrong text.
 */
import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openSqlite } from "../utils/sqlite.js";
import { insertMessage, upsertSession, isFileIndexed, markFileIndexed } from "./db.js";
import type { IndexResult } from "./parser.js";

/** Mirror of Rust `dirs::data_local_dir()` per platform. */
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

function getAmazonQDb(): string {
  return process.env.KIT_AMAZONQ_DB ?? join(dataLocalDir(), "amazon-q", "data.sqlite3");
}

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | undefined {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined;
}

/** The person's typed prompt: `Prompt.prompt` or `CancelledToolUses.prompt`; nothing else. */
function userPrompt(user: unknown): string {
  const content = asObj(asObj(user)?.content);
  const variant = asObj(content?.Prompt) ?? asObj(content?.CancelledToolUses);
  const prompt = variant?.prompt;
  return typeof prompt === "string" ? prompt : "";
}

/** The reply text of `Response` or `ToolUse`. */
function assistantText(assistant: unknown): string {
  const msg = asObj(assistant);
  const variant = asObj(msg?.Response) ?? asObj(msg?.ToolUse);
  const content = variant?.content;
  return typeof content === "string" ? content : "";
}

interface HistoryEntry {
  user?: unknown;
  assistant?: unknown;
}

/** `{ user, assistant }`, or the older tuple `[user, assistant]`. */
function entryParts(entry: unknown): HistoryEntry {
  if (Array.isArray(entry)) return { user: entry[0], assistant: entry[1] };
  return asObj(entry) ?? {};
}

interface ConversationState {
  history?: unknown[];
}

function indexConversation(db: DatabaseSync, key: string, value: string): { messages: number } {
  let state: ConversationState;
  try {
    state = JSON.parse(value) as ConversationState;
  } catch {
    return { messages: 0 };
  }
  if (!Array.isArray(state.history)) return { messages: 0 };

  const sessionId = `amazon-q:${key}`;
  // `key` is the working-directory path → use it as cwd for project-scoped recall.
  const cwd = key.startsWith("/") || /^[A-Za-z]:\\/.test(key) ? key : undefined;
  upsertSession(db, { sessionId, harness: "amazon-q", project: cwd ? undefined : key });

  let messages = 0;
  state.history.forEach((raw, idx) => {
    const entry = entryParts(raw);
    const userText = userPrompt(entry.user).trim();
    if (userText) {
      const added = insertMessage(db, {
        uuid: `amazon-q:${key}:${idx}:user`,
        sessionId,
        type: "user",
        role: "user",
        content: userText,
        cwd,
      });
      if (added) messages++;
    }
    const replyText = assistantText(entry.assistant).trim();
    if (replyText) {
      const added = insertMessage(db, {
        uuid: `amazon-q:${key}:${idx}:assistant`,
        sessionId,
        type: "assistant",
        role: "assistant",
        content: replyText,
        cwd,
      });
      if (added) messages++;
    }
  });
  return { messages };
}

/** Read ~/…/amazon-q/data.sqlite3 and index every conversation. Idempotent + fail-safe. */
export function indexAmazonQSessions(db: DatabaseSync): IndexResult {
  const result: IndexResult = { files: 0, sessions: 0, messages: 0, toolUses: 0, filesSkipped: 0 };
  const dbPath = getAmazonQDb();
  if (!existsSync(dbPath)) return result;

  let st;
  try {
    st = statSync(dbPath);
  } catch {
    return result;
  }
  const mtimeMs = Math.floor(st.mtimeMs);
  if (isFileIndexed(db, dbPath, mtimeMs, st.size)) {
    result.filesSkipped++;
    return result;
  }

  let src: DatabaseSync;
  try {
    src = openSqlite(dbPath, { readOnly: true });
  } catch {
    return result; // locked / unreadable → fail-safe
  }

  try {
    let rows: { key: string; value: string }[];
    try {
      rows = src.prepare("SELECT key, value FROM conversations").all() as unknown as {
        key: string;
        value: string;
      }[];
    } catch {
      markFileIndexed(db, dbPath, mtimeMs, st.size); // table absent / differs → fail-safe
      return result;
    }
    for (const row of rows) {
      if (typeof row.value !== "string") continue;
      const counts = indexConversation(db, row.key, row.value);
      if (counts.messages > 0) result.sessions++;
      result.messages += counts.messages;
    }
    result.files++;
  } finally {
    src.close();
  }

  markFileIndexed(db, dbPath, mtimeMs, st.size);
  return result;
}
