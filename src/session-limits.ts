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
 *
 * What counts as starting a child agent (`childAgentStarts`), from the PreToolUse payload:
 * - the `Task` and `Agent` tools: one agent each;
 * - the `Workflow` tool: one. A workflow script can start many agents, but the hook sees the call
 *   before the script runs and cannot tell how many, so it counts the floor, never zero;
 * - a `Bash` call that starts any agent CLI `nested-agent-bypass` knows (`claude`, `codex`,
 *   `gemini`, `opencode`, `t3`, ...), read through the same carriers, container and remote ones
 *   included, as `gate-bash` (`sh -c`, `npx`, `$(...)`, `ssh host ...`, `docker exec ...`). Only a
 *   short list of management forms is left out (`nonRun`). One per call, even when the command
 *   line starts several. A command line kit cannot read (too long, an unclosed quote) counts.
 * Not counted: `SendMessage`, which resumes or steers an agent that already exists and was counted
 * when it started; any other tool call; `claude --version`, `codex login` or `gemini --help` in
 * Bash. Codex's own sub-agent tools are not seen: kit installs this gate for Claude Code only.
 *
 * The decision is pure (`decideSessionLimits`); the state file is best-effort. Two tool calls of
 * one session running at the same moment can both be counted from the same state, so a limit can
 * be passed by the number of parallel calls. A payload without a session id is not counted.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { readThroughCarriers, type CommandReader } from "./gate-bash-carriers.js";
import { nestedAgentCli } from "./nested-agent-bypass.js";

export interface SessionLimits {
  maxSessionMinutes?: number;
  maxToolCalls?: number;
  maxChildAgents?: number;
}

export interface SessionState {
  start: string;
  calls: number;
  agents: number;
}

/** Tools that start another agent; `Workflow` starts at least one (see the header). */
const AGENT_TOOLS = new Set(["Task", "Agent", "Workflow"]);

/** A whole argument list that only prints something: `claude --version`, `gemini -h`. */
const INFO_FLAGS = new Set(["--version", "-v", "-V", "--help", "-h"]);

/**
 * First arguments that manage the CLI and start no model run, from the vendors' command lists:
 * `claude mcp|config|doctor|update|install|setup-token|plugin|auth|migrate-installer`, `codex
 * login|logout|mcp|completion|apply|features|help`, `gemini mcp|extensions`, `opencode
 * auth|models|upgrade|uninstall`, cursor `agent login|logout|status|update`. One set for every
 * agent: a word here that some CLI would treat as a prompt is still only skipped in first place.
 */
const NON_RUN_FIRST = new Set([
  ...["mcp", "config", "doctor", "update", "upgrade", "install", "uninstall", "setup-token"],
  ...["plugin", "auth", "migrate-installer", "login", "logout", "completion", "apply"],
  ...["features", "help", "extensions", "models", "status"],
]);

/**
 * A start of a recognised agent CLI that runs no agent. Only the first argument decides, so
 * `claude -p mcp` (a prompt "mcp") counts, and so does anything with an option before the
 * subcommand (`codex -c k=v login`): an unknown form counts, because this is a limit.
 */
function nonRun(args: readonly string[]): boolean {
  const first = args[0];
  if (first === undefined) return false;
  return (args.length === 1 && INFO_FLAGS.has(first)) || NON_RUN_FIRST.has(first);
}

const SPAWN_READER: CommandReader<true> = {
  isTarget: (word) => nestedAgentCli(word) !== null,
  read: (_head, args) => (nonRun(args) ? null : true),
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
  return unreadable(command) || readThroughCarriers(command, SPAWN_READER) ? 1 : 0;
}

export function hasLimits(limits: SessionLimits): boolean {
  return (
    limits.maxSessionMinutes !== undefined ||
    limits.maxToolCalls !== undefined ||
    limits.maxChildAgents !== undefined
  );
}

/** The refusal for this call, or the state after counting it. Pure. */
export function decideSessionLimits(
  limits: SessionLimits,
  state: SessionState | null,
  tool: string,
  now: Date,
  input?: unknown,
): { refuse: string } | { next: SessionState } {
  const current = state ?? { start: now.toISOString(), calls: 0, agents: 0 };
  const minutes = (now.getTime() - Date.parse(current.start)) / 60_000;
  if (limits.maxSessionMinutes !== undefined && minutes >= limits.maxSessionMinutes) {
    return {
      refuse: `the session has run ${Math.floor(minutes)} min (limit ${limits.maxSessionMinutes})`,
    };
  }
  if (limits.maxToolCalls !== undefined && current.calls >= limits.maxToolCalls) {
    return {
      refuse: `the session has made ${current.calls} tool calls (limit ${limits.maxToolCalls})`,
    };
  }
  const spawns = childAgentStarts(tool, input);
  if (
    spawns > 0 &&
    limits.maxChildAgents !== undefined &&
    current.agents >= limits.maxChildAgents
  ) {
    return {
      refuse: `the session has started ${current.agents} agents (limit ${limits.maxChildAgents})`,
    };
  }
  return {
    next: { ...current, calls: current.calls + 1, agents: current.agents + spawns },
  };
}

/** Where one session's counters live; the id is hashed so it never becomes a path. */
export function sessionStatePath(home: string, sessionId: string): string {
  const name = createHash("sha256").update(sessionId).digest("hex").slice(0, 32);
  return join(home, ".kit", "sessions", `${name}.json`);
}

export function readSessionState(path: string): SessionState | null {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<SessionState>;
    if (typeof parsed.start !== "string" || Number.isNaN(Date.parse(parsed.start))) return null;
    return {
      start: parsed.start,
      calls: Number.isSafeInteger(parsed.calls) ? (parsed.calls as number) : 0,
      agents: Number.isSafeInteger(parsed.agents) ? (parsed.agents as number) : 0,
    };
  } catch {
    return null;
  }
}

export function writeSessionState(path: string, state: SessionState): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(state) + "\n", { encoding: "utf8", mode: 0o600 });
}
