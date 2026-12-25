/**
 * What kit's gates recorded for one session and each agent in it, from the audit log.
 *
 * A coordinator's summary is written by the agent; this is not. A person can put the two side by side
 * (kit-research `linkedin-batch-2026-12-25-vs-kit`). Grouping only: no model, and no judgement of what
 * the agent meant. Pure.
 */
import type { AuditEvent } from "./audit.js";
import { GATE_PASSED } from "./gate-passed-record.js";
import { NEGATIVE_CONTROL_SESSION } from "./usage-prove-env.js";

interface Refusal {
  at: string;
  gate: string;
  reason: string;
}

export interface AgentAccount {
  /** `main session`, or the agent's type and id as the harness named them. */
  agent: string;
  refused: Refusal[];
  asked: number;
  pushes: string[];
  hosts: string[];
}

export interface SessionAccount {
  session: string | null;
  from: string | null;
  to: string | null;
  agents: AgentAccount[];
  /** Gate refusals in the log that name no session, so they may belong to this one. */
  refusedWithoutSession: number;
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");
const list = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
const meta = (e: AuditEvent): Record<string, unknown> => e.metadata ?? {};
const isRefusal = (e: AuditEvent): boolean =>
  meta(e).phase === "pretooluse-deny" || e.operation === "gate-ask-denied";

function agentName(e: AuditEvent): string {
  const [id, type] = [text(meta(e).agent_id), text(meta(e).agent_type)];
  if (!id) return "main session";
  return type ? `${type} (${id})` : id;
}

/** The session the newest row names, leaving out kit's own gate tests. */
function latestSession(events: readonly AuditEvent[]): string | null {
  const ids = events.map((e) => text(meta(e).session_id));
  return ids.filter((id) => id && id !== NEGATIVE_CONTROL_SESSION).at(-1) ?? null;
}

function addRow(account: AgentAccount, e: AuditEvent): void {
  if (isRefusal(e)) {
    const reason = e.error ?? text(meta(e).matched_pattern);
    account.refused.push({ at: e.timestamp, gate: e.operation, reason });
  } else if (e.operation === "gate-ask") account.asked++;
  else if (e.operation === GATE_PASSED) {
    account.pushes.push(...list(meta(e).pushes));
    for (const host of list(meta(e).hosts))
      if (!account.hosts.includes(host)) account.hosts.push(host);
  }
}

/** The account of `wanted`, or of the newest session in the log. */
export function sessionAccount(events: readonly AuditEvent[], wanted?: string): SessionAccount {
  const session = wanted ?? latestSession(events);
  const rows = session ? events.filter((e) => text(meta(e).session_id) === session) : [];
  const agents = new Map<string, AgentAccount>();
  for (const e of rows) {
    const agent = agentName(e);
    const account = agents.get(agent) ?? { agent, refused: [], asked: 0, pushes: [], hosts: [] };
    agents.set(agent, account);
    addRow(account, e);
  }
  return {
    session,
    from: rows[0]?.timestamp ?? null,
    to: rows.at(-1)?.timestamp ?? null,
    agents: [...agents.values()],
    refusedWithoutSession: events.filter((e) => isRefusal(e) && !text(meta(e).session_id)).length,
  };
}
