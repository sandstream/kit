/**
 * Who made a tool call, as the harness names it in the hook payload, for the audit rows the gates write.
 *
 * Claude Code runs a subagent's tool calls through the same hooks with the parent's `session_id`, and
 * adds `agent_id` and `agent_type` (code.claude.com/docs/en/hooks, read 2026-12-25). Without them a
 * refusal of a subagent looks like the main session's. A harness that names no agent gives a row
 * without one. The values are the harness's words and bounded, not verified. Pure.
 */
const MAX = 200;

export interface GateActor {
  session_id?: string;
  agent_id?: string;
  agent_type?: string;
}

/** The session and agent a payload names; an absent or empty field is left out. */
export function gateActor(payload: unknown): GateActor {
  const fields = (payload && typeof payload === "object" ? payload : {}) as Record<string, unknown>;
  const out: GateActor = {};
  for (const key of ["session_id", "agent_id", "agent_type"] as const) {
    const value = fields[key];
    if (typeof value === "string" && value !== "") out[key] = value.slice(0, MAX);
  }
  return out;
}
