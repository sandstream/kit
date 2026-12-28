/**
 * The camelCase hook envelope of Grok Build's terminal UI, read as the snake_case one kit's gates know.
 *
 * That surface loads `.claude/settings.json` and `.cursor/hooks.json` by default, so kit's gates run
 * there, but its events carry `hookEventName`, `sessionId`, `toolName` and `toolInput`
 * (docs.grok.com/build/features/hooks, "The script contract", read 2026-12-28). Every gate reads
 * `tool_input`, so each of them found no command, file or address, and allowed the call.
 *
 * Only a payload that carries `toolInput` is touched: Copilot CLI also sends `toolName`, with
 * `toolArgs`, and keeps its own reader. A field the harness already sent in snake_case wins. Pure.
 */
const FIELDS = [
  ["hookEventName", "hook_event_name"],
  ["sessionId", "session_id"],
  ["toolName", "tool_name"],
  ["toolInput", "tool_input"],
] as const;

/** The tool input as an object when the harness sent it as JSON text; otherwise as it came. */
function readInput(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return value;
  }
}

export function normalizeHookEnvelope(payload: unknown): unknown {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return payload;
  const sent = payload as Record<string, unknown>;
  if (sent.toolInput === undefined) return payload;
  const out: Record<string, unknown> = { ...sent };
  for (const [camel, snake] of FIELDS) {
    if (sent[camel] === undefined || sent[snake] !== undefined) continue;
    out[snake] = camel === "toolInput" ? readInput(sent[camel]) : sent[camel];
  }
  return out;
}
