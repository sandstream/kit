/**
 * `kit memory hook turn-end`: the opt-in Stop hook that `kit memory install --turn-end-needs`
 * wires. It asks the agent to end each turn's final message with one line that says what it
 * needs from the person:
 *
 *   needs: none|answer|review|decision — <short text>      (" - " is accepted for " — ")
 *
 * kit checks the format of that line only, with one regular expression; it never judges what the
 * line says (ADR-0007). When the line is missing, the hook prints a Stop `block` decision so the
 * harness sends the turn back once; on the next stop the harness sets `stop_hook_active` and the
 * hook allows, so it can never loop.
 *
 * Claude Code and Codex send the same Stop payload and read the same `{"decision":"block",
 * "reason"}` answer on stdout with exit 0 (Codex: openai/codex at 3ce8141a,
 * `codex-rs/hooks/schema/generated/stop.command.input.schema.json` and
 * `codex-rs/hooks/src/events/stop.rs:263-310`). Codex treats any other non-empty stdout as a
 * failed hook, so an allow prints nothing.
 *
 * FAIL OPEN: this is a format nudge, not a security gate. A missing, malformed or oversized
 * payload, an unreadable transcript, or any error allows the stop silently.
 */
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { readHookPayload, type HookPayload } from "../utils/hook-payload.js";

/** The whole last non-empty line, trimmed. Deterministic; the text after the dash is not read. */
export const NEEDS_LINE = /^needs: (?:none|answer|review|decision)(?: (?:—|-) \S.*)?$/;

export const TURN_END_REASON =
  "End your turn with one line: needs: none|answer|review|decision — <what you need>";

/** Only the end of a transcript is read: the final assistant message is the last record. */
const TRANSCRIPT_TAIL_BYTES = 1024 * 1024;

/** Whether the last non-empty line of `text` is a well-formed needs line. */
export function endsWithNeedsLine(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const last = lines.at(-1);
  return last !== undefined && NEEDS_LINE.test(last);
}

function textOfContent(content: unknown): string | undefined {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return undefined;
  const texts: string[] = [];
  for (const block of content) {
    const b = block as { type?: unknown; text?: unknown } | null;
    const isText = b?.type === "text" || b?.type === "output_text";
    if (isText && typeof b?.text === "string") texts.push(b.text);
  }
  return texts.length > 0 ? texts.join("\n") : undefined;
}

/**
 * The text of one transcript record when it is an assistant message with text. Claude Code writes
 * `{type:"assistant", message:{content:[{type:"text", text}]}}`; a Codex rollout writes
 * `{type:"response_item", payload:{type:"message", role:"assistant", content:[{type:"output_text", text}]}}`.
 */
function assistantText(record: unknown): string | undefined {
  if (!record || typeof record !== "object") return undefined;
  const r = record as {
    type?: unknown;
    isSidechain?: unknown;
    message?: unknown;
    payload?: unknown;
  };
  if (r.type === "assistant" && r.isSidechain !== true) {
    return textOfContent((r.message as { content?: unknown } | null)?.content);
  }
  const p = r.payload as { type?: unknown; role?: unknown; content?: unknown } | null | undefined;
  if (r.type === "response_item" && p?.type === "message" && p.role === "assistant") {
    return textOfContent(p.content);
  }
  return undefined;
}

/** The text of the last assistant record with text in a JSONL transcript; unparseable lines are skipped. */
export function lastAssistantText(jsonl: string): string | undefined {
  const lines = jsonl.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }
    const text = assistantText(record);
    if (text !== undefined) return text;
  }
  return undefined;
}

/**
 * The last `maxBytes` of a regular file, starting at a line boundary, or undefined when it cannot
 * be read. A FIFO or device is not opened: a read from one could hold up the turn.
 */
export function readTranscriptTail(
  path: string,
  maxBytes = TRANSCRIPT_TAIL_BYTES,
): string | undefined {
  let fd: number | undefined;
  try {
    // Open first, then check what was opened: no window between the check and the read.
    // O_NONBLOCK keeps a FIFO from holding up the open; Windows has no such flag and no FIFOs.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile()) return undefined;
    const size = stat.size;
    const length = Math.min(size, maxBytes);
    const buf = Buffer.alloc(length);
    const read = readSync(fd, buf, 0, length, size - length);
    const text = buf.subarray(0, read).toString("utf8");
    // A tail that starts mid-file starts mid-record: drop that partial first line.
    return length < size ? text.slice(text.indexOf("\n") + 1) : text;
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function finalAssistantText(
  payload: HookPayload,
  readTail: (path: string) => string | undefined,
): string | undefined {
  const direct = payload.last_assistant_message;
  if (typeof direct === "string" && direct.trim()) return direct;
  const path = payload.transcript_path;
  if (typeof path !== "string" || !path) return undefined;
  const tail = readTail(path);
  return tail === undefined ? undefined : lastAssistantText(tail);
}

/**
 * The hook's stdout for a Stop payload: the block decision when the final assistant message lacks
 * the needs line, otherwise undefined (allow, print nothing). Pure apart from `readTail`.
 */
export function turnEndOutput(
  payload: HookPayload | undefined,
  readTail: (path: string) => string | undefined = readTranscriptTail,
): string | undefined {
  if (!payload || payload.stop_hook_active === true) return undefined;
  const text = finalAssistantText(payload, readTail);
  if (text === undefined || endsWithNeedsLine(text)) return undefined;
  return JSON.stringify({ decision: "block", reason: TURN_END_REASON });
}

/** Entry point for `kit memory hook turn-end`. Always exits 0; see FAIL OPEN above. */
export async function runTurnEndHook(): Promise<boolean> {
  try {
    const out = turnEndOutput(await readHookPayload());
    if (out) console.log(out);
  } catch {
    /* fail open: a format nudge never holds up a stop */
  }
  return true;
}
