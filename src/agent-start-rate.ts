/**
 * The hourly cap on agent starts, for the agent CLIs a shell command runs (`claude -p`, `codex
 * exec`, ...). `gate-limits` is wired on the agent tools only by default, so a loop of `claude -p`
 * in Bash passed uncounted (kit-research `decision-sweep-2026-12-21`, B346). `gate-bash` sees every
 * shell command, so it counts them here, in the state file `gate-limits` keeps
 * (`src/session-limits.ts`): one per call, however many the command line starts.
 *
 * A payload without a session id is not counted, and a state file that cannot be written never
 * changes the verdict: this is a brake on a runaway loop, not a boundary.
 */
import { homedir } from "node:os";
import { resolve } from "node:path";
import {
  childAgentStarts,
  decideAgentRate,
  readSessionState,
  sessionLimitsFromConfig,
  sessionStatePath,
  toolCallKey,
  writeSessionState,
  LIMIT_NEXT_STEP,
  type SessionLimits,
} from "./session-limits.js";

/** The per-session limits in `.kit.toml [governance.agent]`; the defaults when there is no config. */
export async function configuredSessionLimits(cwd: string = process.cwd()): Promise<SessionLimits> {
  const { loadConfig } = await import("./config.js");
  const config = await loadConfig(resolve(cwd, ".kit.toml")).catch(() => undefined);
  return sessionLimitsFromConfig(config?.governance?.agent);
}

/** Why this call may not start another agent, or null; a start that may is counted. */
export async function agentRateRefusal(
  payload: unknown,
  commands: readonly string[],
  home: string = homedir(),
  now: Date = new Date(),
): Promise<string | null> {
  const id = (payload as { session_id?: unknown } | null)?.session_id;
  if (typeof id !== "string" || id === "") return null;
  if (!commands.some((command) => childAgentStarts("Bash", { command }) > 0)) return null;
  const limit = (await configuredSessionLimits()).maxChildAgentsPerHour;
  const path = sessionStatePath(home, id);
  const state = readSessionState(path) ?? { start: now.toISOString(), calls: 0, agents: 0 };
  const rate = decideAgentRate(limit, state.agentStarts ?? [], toolCallKey(payload), 1, now);
  if ("refuse" in rate) return `${rate.refuse}; ${LIMIT_NEXT_STEP}`;
  try {
    writeSessionState(path, { ...state, agentStarts: rate.starts });
  } catch {
    // best-effort, as in gate-limits
  }
  return null;
}
