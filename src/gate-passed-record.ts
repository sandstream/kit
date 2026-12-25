/**
 * An audit row for a call that leaves the machine and that a gate let through: a `git push`, or a host
 * inside the signed scope. The log held refusals only, so `kit audit session` could not say what left
 * (kit-research `linkedin-batch-2026-12-25-vs-kit`). "Let through" is all the row claims: the gate runs
 * before the command, so whether the push succeeded is not known.
 *
 * Not recorded: other commands that passed, a push inside a script file, and hosts where no signed
 * scope is set (the egress gate then refuses or is not wired). Best effort: a record that cannot be
 * written never changes a verdict.
 */
import { resolve } from "node:path";
import { gateActor } from "./gate-actor.js";

export const GATE_PASSED = "gate-passed";
const MAX_LISTED = 20;

/** `git push` targets in `command`, as `origin feature` or `(default)`, without credentials in a URL. */
async function pushesIn(commands: readonly string[], cwd: string): Promise<string[]> {
  const { findGitNetworkCommands } = await import("./broker/git-remote-hosts.js");
  return commands
    .flatMap((command) => findGitNetworkCommands(command, cwd))
    .filter((found) => found.sub === "push")
    .map((found) => found.positionals.join(" ").replace(/\/\/[^/@\s]*@/g, "//") || "(default)");
}

/** Record what `gate` let through for one tool call, if anything left. Always true: the gate allows. */
export async function recordGatePassed(
  gate: string,
  payload: unknown,
  passed: { commands?: readonly string[]; hosts?: readonly string[] },
): Promise<true> {
  try {
    const pushes = await pushesIn(passed.commands ?? [], process.cwd());
    const hosts = [...new Set(passed.hosts ?? [])];
    if (pushes.length + hosts.length === 0) return true;
    const { loadConfig } = await import("./config.js");
    const { mergeGovernanceConfigAsync } = await import("./governance.js");
    const { logAuditEvent } = await import("./audit.js");
    // No .kit.toml is not "no audit": the row is written with the defaults, as a deny is.
    const config = await loadConfig(resolve(process.cwd(), ".kit.toml")).catch(() => undefined);
    const governance = await mergeGovernanceConfigAsync(config?.governance);
    await logAuditEvent(governance, {
      operation: GATE_PASSED,
      environment: governance.environment,
      success: true,
      metadata: {
        phase: "pretooluse-passed",
        gate,
        ...(pushes.length ? { pushes: pushes.slice(0, MAX_LISTED) } : {}),
        ...(hosts.length ? { hosts: hosts.slice(0, MAX_LISTED) } : {}),
        ...gateActor(payload),
      },
    });
  } catch {
    // best effort: see the header
  }
  return true;
}
