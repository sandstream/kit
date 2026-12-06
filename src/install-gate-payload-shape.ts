/**
 * Whether `kit gate-bash` recognises a hook payload's shape. `extractCommandsFromHookPayload`
 * returns [] for a payload it cannot read, and the gate allowed [] as "no shell command here". So a
 * harness that renamed its command field, or a payload kit has never seen, passed every command
 * (kit-research open-items-2026-11-25 #6). This module tells the two apart:
 *
 * - allowed: an event that names no tool, and a tool that is not a shell tool (Gemini CLI and Cline
 *   run the gate for every tool; Claude Code's orchestration group for MCP tools);
 * - denied: a payload that is not a JSON object; an empty body or `{}` (gate-bash only, through
 *   emptyPayloadReason: no harness kit wires sends one, so it is a payload kit cannot read); a command field that is not text or a list; a
 *   shell tool, or Cursor's `beforeShellExecution`, with no command; an object that names neither a
 *   tool, an event nor a command.
 *
 * The shell tool names are those kit's installers match on: Claude Code and Codex `Bash`/
 * `PowerShell`, Amazon Q `execute_bash`/`execute_cmd`, Kiro `shell`, Factory Droid `Execute`,
 * Augment `bash`/`launch-process`, Gemini CLI `run_shell_command`, Antigravity `run_command`,
 * Copilot CLI `bash`/`powershell`. Cline's are read by install-gate-payload.ts. Pure.
 */
const SHELL_TOOLS = new Set([
  "bash",
  "powershell",
  "execute_bash",
  "execute_cmd",
  "shell",
  "execute",
  "launch-process",
  "run_shell_command",
  "run_command",
]);

const SHELL_EVENTS = new Set(["beforeShellExecution"]);

const text = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

/** The tool a payload names: Claude-style, Copilot, Amp or Antigravity. */
function toolName(p: Record<string, unknown>): string | undefined {
  const call = p.toolCall as { name?: unknown } | undefined;
  return text(p.tool_name) ?? text(p.toolName) ?? text(p.tool) ?? text(call?.name);
}

/** A shell tool, or Cursor's shell event: a call that must carry a command. */
function isShellCall(tool: string | undefined, event: string | undefined): boolean {
  if (tool !== undefined && SHELL_TOOLS.has(tool.toLowerCase())) return true;
  return event !== undefined && SHELL_EVENTS.has(event);
}

// No rewrite by the agent is known to be safe for a payload kit cannot read, so the refusal asks
// for the person (install-gate-next-step, "unreadable tool call").
const DENY =
  "so kit cannot tell what would run; it is blocked (fail-closed). Ask the person to check which " +
  "harness runs this hook.";

/**
 * Why gate-bash refuses an empty payload: an empty body (which gate-bash reads as `{}`) or `{}`.
 * Every harness kit wires names a tool, an event or a command (the fixtures in
 * install-gate-payload-shape.test.ts), so an empty object is a payload kit cannot read, not "no
 * shell command here". unrecognisedPayloadReason still allows `{}`: gate-egress shares it, and
 * this change is gate-bash's.
 */
export function emptyPayloadReason(payload: unknown): string | undefined {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return undefined;
  if (Object.keys(payload).length > 0) return undefined;
  return `the hook payload is empty (no body, or {}), and no harness kit wires sends one, ${DENY}`;
}

/**
 * Why gate-bash refuses this payload's shape, or undefined when the shape is one it knows.
 * `rawCommand` is the payload's command field as the extractor found it (undefined: none).
 */
export function unrecognisedPayloadReason(
  payload: unknown,
  rawCommand: unknown,
): string | undefined {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return `the hook payload is not a JSON object, ${DENY}`;
  }
  if (typeof rawCommand === "string" || Array.isArray(rawCommand)) return undefined;
  if (rawCommand !== undefined) {
    return `the command is ${rawCommand === null ? "null" : `a ${typeof rawCommand}`}, not text, ${DENY}`;
  }
  const p = payload as Record<string, unknown>;
  const tool = toolName(p);
  const event = text(p.hook_event_name);
  if (isShellCall(tool, event)) {
    return `the ${tool ?? event} shell call carries no command kit can read, ${DENY}`;
  }
  if (tool !== undefined || event !== undefined || Object.keys(p).length === 0) return undefined;
  const keys = Object.keys(p).slice(0, 8).join(", ");
  return `the hook payload has a shape kit does not know (keys: ${keys}): it names no tool, event or command, ${DENY}`;
}
