/**
 * Per-session limits for an agent run: wall-clock minutes, tool calls, and child agents.
 *
 * kit-research `agent-swarms-security-guide-vs-kit`: the guide asks for limits on elapsed time,
 * tool calls and child agents. `[governance.agent]` had per-day tokens and per-hour operations
 * only. `kit gate-limits` (opt-in, every tool) counts each session's calls in
 * `~/.kit/sessions/<hash>.json` and refuses once a limit in `.kit.toml` is reached:
 *
 *   [governance.agent]
 *   max_session_minutes = 120
 *   max_tool_calls_per_session = 500
 *   max_child_agents = 4
 *   max_child_agents_per_hour = 100   # this one holds without being set
 *
 * What counts as starting a child agent (`childAgentStarts`), from the PreToolUse payload:
 * - the `Task` and `Agent` tools: one agent each;
 * - the `Workflow` tool: one. A workflow script can start many agents, but the hook sees the call
 *   before the script runs and cannot tell how many, so it counts the floor, never zero;
 * - a `Bash` call that starts any agent CLI `nested-agent-bypass` knows (`claude`, `codex`,
 *   `gemini`, `opencode`, `t3`, ...), read through the same carriers, container and remote ones
 *   included, as `gate-bash` (`sh -c`, `npx`, `$(...)`, `ssh host ...`, `docker exec ...`). Only
 *   each CLI's own management forms are left out (`nonRun`). One per call, even when the command
 *   line starts several. A command line kit cannot read counts: too long, an unclosed quote, or
 *   carriers nested past the walk's depth limit. Orca's commands that start an agent count too
 *   (`gate-bash-orca`).
 * Not counted: `SendMessage`, which resumes or steers an agent that already exists and was counted
 * when it started; any other tool call; `claude --version`, `codex login` or `gemini --help` in
 * Bash. Codex's own sub-agent tools are not seen: kit installs this gate for Claude Code only.
 *
 * Consecutive denies (`max_consecutive_denies`) count tool calls, not gate refusals. gate-limits
 * runs beside the other gates of the same call, in either order, so the state keeps the open call
 * (`lastCall`, keyed by `toolCallKey`) apart from the closed streak (`denyStreak`). A refusal marks
 * the open call denied, however many gates refuse it; a new call key closes the open call, which
 * adds one to the streak if it was denied and resets it if not. gate-limits decides from closed
 * calls only. Without a `tool_use_id` in the payload, the key is a fingerprint of tool and input,
 * which a retried call repeats, so each gate-limits run opens a new call: that case assumes
 * gate-limits runs before the other gates of the call.
 *
 * `max_child_agents_per_hour` is the one limit with a default (`DEFAULT_CHILD_AGENTS_PER_HOUR`): a
 * loop that starts agents is stopped in a project that set nothing (kit-research
 * `decision-sweep-2026-12-21`, B346). It is a rate, not a total: a measured session started 329
 * agents in 29 days and never more than 17 in an hour, so a total low enough to stop a loop would
 * have stopped that work. `kit agent-config` wires gate-limits on the agent tools for it, and
 * `gate-bash` counts agent CLIs itself (src/agent-start-rate.ts). A call both gates see counts once,
 * by its tool_use_id.
 *
 * The decision is pure (`decideSessionLimits`); the state file is best-effort. Two tool calls of
 * one session running at the same moment can both be counted from the same state, so a limit can
 * be passed by the number of parallel calls. A payload without a session id is not counted.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { walkCarriers, type CommandReader } from "./gate-bash-carriers.js";
import { nestedAgentCli } from "./nested-agent-bypass.js";
import { isOrca, orcaStartsAgent } from "./gate-bash-orca.js";

export interface SessionLimits {
  maxSessionMinutes?: number;
  maxToolCalls?: number;
  maxChildAgents?: number;
  /** Refuse to start another agent once this many started within the last hour. */
  maxChildAgentsPerHour?: number;
  /** Refuse once the exact same (tool, input) call is made this many times in a row. */
  maxRepeatedCalls?: number;
  /** Refuse once the session hits this many consecutive gate denials without a passing call. */
  maxConsecutiveDenies?: number;
}

export interface AgentStart {
  at: number;
  call: string;
}

export interface SessionState {
  start: string;
  calls: number;
  agents: number;
  /** The agent starts of the last hour: when (epoch ms) and in which tool call. */
  agentStarts?: AgentStart[];
  lastCallHash?: string;
  repeatStreak?: number;
  /** Denied calls in a row, among calls already closed. */
  denyStreak?: number;
  /** The open tool call: its `toolCallKey`, and whether a gate refused it. */
  lastCall?: { id: string; denied: boolean };
}

/**
 * The key one tool call shares across every gate it passes: `id:<tool_use_id>`, or without one
 * `fp:<fingerprint of tool and input>`. Pure.
 */
export function toolCallKey(payload: unknown): string {
  const p = (payload ?? {}) as { tool_use_id?: unknown; tool_name?: unknown; tool_input?: unknown };
  if (typeof p.tool_use_id === "string" && p.tool_use_id !== "") return `id:${p.tool_use_id}`;
  return `fp:${callFingerprint(typeof p.tool_name === "string" ? p.tool_name : "", p.tool_input)}`;
}

/**
 * The deny state once the call `key` is seen: the open call is closed when `key` is another call,
 * or always when `alwaysNew` (gate-limits without a tool_use_id). Pure.
 */
function denyStateFor(
  current: SessionState,
  key: string,
  alwaysNew: boolean,
): Pick<SessionState, "denyStreak" | "lastCall"> {
  const open = current.lastCall;
  if (open && open.id === key && !alwaysNew)
    return { denyStreak: current.denyStreak, lastCall: open };
  const streak = current.denyStreak ?? 0;
  return {
    denyStreak: open === undefined ? current.denyStreak : open.denied ? streak + 1 : 0,
    lastCall: { id: key, denied: false },
  };
}

/** Tools that start another agent; `Workflow` starts at least one (see the header). */
const AGENT_TOOLS = new Set(["Task", "Agent", "Workflow"]);

/** A whole argument list that only prints something: `claude --version`, `gemini -h`. */
const INFO_FLAGS = new Set(["--version", "-v", "-V", "--help", "-h"]);

/**
 * Per agent, the subcommands that manage the CLI and start no model run, from each vendor's
 * command list. A word is skipped only for its own CLI: `codex login` passes, `claude login`
 * counts. Agents not listed have none.
 */
const NON_RUN_SUBCOMMANDS = new Map<string, Set<string>>([
  [
    "claude",
    new Set(["mcp", "config", "doctor", "update", "install", "setup-token", "migrate-installer"]),
  ],
  ["codex", new Set(["login", "logout", "mcp", "completion", "apply", "features", "help"])],
  ["gemini", new Set(["mcp", "extensions"])],
  ["opencode", new Set(["auth", "models", "upgrade", "uninstall"])],
  ["cursor-agent", new Set(["login", "logout", "status", "update"])],
]);

/**
 * A start of a recognised agent CLI that runs no agent: a lone info flag, or the CLI's own
 * management subcommand in first place followed by options only. Each of these CLIs also takes a
 * prompt as positional words, so `claude doctor fix the build` counts, as do `claude -p mcp` and
 * `codex -c k=v login`: an unknown form counts, because this is a limit.
 */
function nonRun(agent: string, args: readonly string[]): boolean {
  const [first, ...rest] = args;
  if (first === undefined) return false;
  if (args.length === 1 && INFO_FLAGS.has(first)) return true;
  const own = NON_RUN_SUBCOMMANDS.get(agent);
  return own !== undefined && own.has(first) && rest.every((a) => a.startsWith("-"));
}

const SPAWN_READER: CommandReader<true> = {
  isTarget: (word) => nestedAgentCli(word) !== null || isOrca(word),
  read: (head, args) => {
    const agent = nestedAgentCli(head);
    const starts = agent === null ? orcaStartsAgent(args) : !nonRun(agent, args);
    return starts ? true : null;
  },
  // An agent started inside a container or on another host is still a child of this session.
  remote: true,
};

/** An unclosed quote: the carrier walk cannot read the command as a shell would. */
function unclosedQuote(command: string): boolean {
  let quote = "";
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (c === "\\" && quote !== "'") i++;
    else if (quote === "" && (c === "'" || c === '"')) quote = c;
    else if (c === quote) quote = "";
  }
  return quote !== "";
}

/** A Bash command line kit cannot read through, which a limit counts as a start. */
function unreadable(command: string): boolean {
  return command.length > 100_000 || unclosedQuote(command);
}

/** How many child agents this tool call starts, as far as the hook input shows: 0 or 1. Pure. */
export function childAgentStarts(tool: string, input?: unknown): number {
  if (AGENT_TOOLS.has(tool)) return 1;
  if (tool !== "Bash") return 0;
  const command = (input as { command?: unknown } | null | undefined)?.command;
  if (typeof command !== "string") return 0;
  if (unreadable(command)) return 1;
  const walk = walkCarriers(command, SPAWN_READER);
  return walk.found || walk.exhausted ? 1 : 0;
}

export function hasLimits(limits: SessionLimits): boolean {
  return (
    limits.maxSessionMinutes !== undefined ||
    limits.maxToolCalls !== undefined ||
    limits.maxChildAgents !== undefined ||
    limits.maxChildAgentsPerHour !== undefined ||
    limits.maxRepeatedCalls !== undefined ||
    limits.maxConsecutiveDenies !== undefined
  );
}

/** Agent starts per hour a session gets when `.kit.toml` says nothing. */
export const DEFAULT_CHILD_AGENTS_PER_HOUR = 100;
const HOUR_MS = 3_600_000;

/**
 * Count `spawns` agent starts in the tool call `call` against the hourly limit: the refusal, or the
 * starts of the last hour with these added. A call already counted (another gate saw it first) is
 * not counted or refused again. A key without a tool_use_id is a fingerprint a loop repeats, so it
 * always counts. Pure.
 */
export function decideAgentRate(
  limit: number | undefined,
  starts: readonly AgentStart[],
  call: string,
  spawns: number,
  now: Date,
): { refuse: string } | { starts: AgentStart[] } {
  const at = now.getTime();
  const recent = starts.filter((s) => at - s.at < HOUR_MS);
  if (spawns === 0) return { starts: recent };
  if (call.startsWith("id:") && recent.some((s) => s.call === call)) return { starts: recent };
  if (limit !== undefined && recent.length >= limit) {
    return {
      refuse: `the session has started ${recent.length} agents in the last hour (limit ${limit}, max_child_agents_per_hour in .kit.toml [governance.agent])`,
    };
  }
  return { starts: [...recent, ...Array.from({ length: spawns }, () => ({ at, call }))] };
}

/** Map `.kit.toml [governance.agent]` fields to `SessionLimits`. Pure. */
export function sessionLimitsFromConfig(agent?: {
  max_session_minutes?: number;
  max_tool_calls_per_session?: number;
  max_child_agents?: number;
  max_child_agents_per_hour?: number;
  max_repeated_calls?: number;
  max_consecutive_denies?: number;
}): SessionLimits {
  return {
    maxSessionMinutes: agent?.max_session_minutes,
    maxToolCalls: agent?.max_tool_calls_per_session,
    maxChildAgents: agent?.max_child_agents,
    maxChildAgentsPerHour: agent?.max_child_agents_per_hour ?? DEFAULT_CHILD_AGENTS_PER_HOUR,
    maxRepeatedCalls: agent?.max_repeated_calls,
    maxConsecutiveDenies: agent?.max_consecutive_denies,
  };
}

/** True when a limit is set that only a gate on every tool can hold, not one on the agent tools. */
export function needsEveryTool(l: SessionLimits): boolean {
  const limits = [l.maxSessionMinutes, l.maxToolCalls, l.maxRepeatedCalls, l.maxConsecutiveDenies];
  return limits.some((limit) => limit !== undefined);
}

/** What the agent does next, and what the person can: nothing else ends a limit that is reached. */
export const LIMIT_NEXT_STEP =
  "stop and hand the remaining work to a person, who can start a new session or change the limit under [governance.agent] in .kit.toml";

/** Deterministic canonical JSON so equivalent objects hash identically regardless of key order. */
function canonicalValue(v: unknown, depth = 0): string {
  if (depth > 8 || v === undefined) return "null";
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map((item) => canonicalValue(item, depth + 1)).join(",")}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalValue(obj[k], depth + 1)}`).join(",")}}`;
}

/** Short SHA-256 fingerprint for `(tool, input)` used by the repeat-call loop breaker. Pure. */
export function callFingerprint(tool: string, input?: unknown): string {
  return createHash("sha256")
    .update(tool)
    .update("\0")
    .update(canonicalValue(input))
    .digest("hex")
    .slice(0, 24);
}

function quotaRefusal(
  limits: SessionLimits,
  current: SessionState,
  spawns: number,
  now: Date,
): string | null {
  const minutes = (now.getTime() - Date.parse(current.start)) / 60_000;
  if (limits.maxSessionMinutes !== undefined && minutes >= limits.maxSessionMinutes) {
    return `the session has run ${Math.floor(minutes)} min (limit ${limits.maxSessionMinutes})`;
  }
  const denies = current.denyStreak ?? 0; // closed calls only (see the header)
  if (limits.maxConsecutiveDenies !== undefined && denies >= limits.maxConsecutiveDenies) {
    return `the session hit ${denies} consecutive gate denials (limit ${limits.maxConsecutiveDenies})`;
  }
  if (limits.maxToolCalls !== undefined && current.calls >= limits.maxToolCalls) {
    return `the session has made ${current.calls} tool calls (limit ${limits.maxToolCalls})`;
  }
  if (
    spawns > 0 &&
    limits.maxChildAgents !== undefined &&
    current.agents >= limits.maxChildAgents
  ) {
    return `the session has started ${current.agents} agents (limit ${limits.maxChildAgents})`;
  }
  return null;
}

function applyRepeatBreaker(
  limits: SessionLimits,
  current: SessionState,
  next: SessionState,
  tool: string,
  input?: unknown,
): string | null {
  if (limits.maxRepeatedCalls === undefined) return null;
  const hash = callFingerprint(tool, input);
  const priorStreak = current.lastCallHash === hash ? (current.repeatStreak ?? 1) : 0;
  if (priorStreak >= limits.maxRepeatedCalls) {
    return `the same tool call (${tool}) was repeated ${priorStreak} times in a row (limit ${limits.maxRepeatedCalls})`;
  }
  next.lastCallHash = hash;
  next.repeatStreak = priorStreak + 1;
  return null;
}

/**
 * The state as gate-limits sees it for the call `key` (`toolCallKey`): the open call is closed
 * when `key` is another call, or always for a key without a tool_use_id (see the header). Pure.
 */
export function openToolCall(state: SessionState | null, key: string, now: Date): SessionState {
  const current = state ?? { start: now.toISOString(), calls: 0, agents: 0 };
  return { ...current, ...denyStateFor(current, key, !key.startsWith("id:")) };
}

/** The refusal for this call, or the state after counting it; run `openToolCall` first. Pure. */
export function decideSessionLimits(
  limits: SessionLimits,
  state: SessionState | null,
  tool: string,
  now: Date,
  input?: unknown,
): { refuse: string } | { next: SessionState } {
  const current = state ?? { start: now.toISOString(), calls: 0, agents: 0 };
  const spawns = childAgentStarts(tool, input);
  const quota = quotaRefusal(limits, current, spawns, now);
  if (quota) return { refuse: quota };
  const rate = decideAgentRate(
    limits.maxChildAgentsPerHour,
    current.agentStarts ?? [],
    current.lastCall?.id ?? "",
    spawns,
    now,
  );
  if ("refuse" in rate) return rate;
  const next: SessionState = {
    start: current.start,
    calls: current.calls + 1,
    agents: current.agents + spawns,
  };
  const repeat = applyRepeatBreaker(limits, current, next, tool, input);
  if (repeat) return { refuse: repeat };
  if (current.denyStreak !== undefined) next.denyStreak = current.denyStreak;
  if (current.lastCall) next.lastCall = current.lastCall;
  if (limits.maxChildAgentsPerHour !== undefined && rate.starts.length > 0)
    next.agentStarts = rate.starts;
  return { next };
}

/**
 * Mark the tool call `callKey` denied (best-effort, called on PreToolUse denies). A second gate
 * refusing the same call changes nothing; a deny for a call gate-limits has not opened yet closes
 * the open one first.
 */
export function recordSessionDeny(
  home: string,
  sessionId: string,
  callKey: string,
  now = new Date(),
): void {
  try {
    const path = sessionStatePath(home, sessionId);
    const current = readSessionState(path) ?? { start: now.toISOString(), calls: 0, agents: 0 };
    const deny = denyStateFor(current, callKey, false);
    writeSessionState(path, {
      ...current,
      denyStreak: deny.denyStreak ?? 0,
      lastCall: { id: callKey, denied: true },
    });
  } catch {
    /* best-effort: never change a gate verdict */
  }
}

/** Where one session's counters live; the id is hashed so it never becomes a path. */
export function sessionStatePath(home: string, sessionId: string): string {
  const name = createHash("sha256").update(sessionId).digest("hex").slice(0, 32);
  return join(home, ".kit", "sessions", `${name}.json`);
}

function validStarts(stored: unknown): AgentStart[] {
  return (Array.isArray(stored) ? (stored as Partial<AgentStart>[]) : []).flatMap((s) =>
    Number.isFinite(s?.at) && typeof s.call === "string" ? [{ at: s.at!, call: s.call }] : [],
  );
}

export function readSessionState(path: string): SessionState | null {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<SessionState>;
    if (typeof parsed.start !== "string" || Number.isNaN(Date.parse(parsed.start))) return null;
    const state: SessionState = {
      start: parsed.start,
      calls: Number.isSafeInteger(parsed.calls) ? (parsed.calls as number) : 0,
      agents: Number.isSafeInteger(parsed.agents) ? (parsed.agents as number) : 0,
    };
    if (typeof parsed.lastCallHash === "string") state.lastCallHash = parsed.lastCallHash;
    if (Number.isSafeInteger(parsed.repeatStreak) && (parsed.repeatStreak as number) >= 0) {
      state.repeatStreak = parsed.repeatStreak;
    }
    if (Number.isSafeInteger(parsed.denyStreak) && (parsed.denyStreak as number) >= 0) {
      state.denyStreak = parsed.denyStreak;
    }
    const starts = validStarts(parsed.agentStarts);
    if (starts.length > 0) state.agentStarts = starts;
    const last = parsed.lastCall as { id?: unknown; denied?: unknown } | undefined;
    if (last && typeof last.id === "string" && typeof last.denied === "boolean") {
      state.lastCall = { id: last.id, denied: last.denied };
    }
    return state;
  } catch {
    return null;
  }
}

export function writeSessionState(path: string, state: SessionState): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(state) + "\n", { encoding: "utf8", mode: 0o600 });
}
