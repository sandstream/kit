/**
 * Orca's command line (`stablyai/orca`, read as data at `f3b2e0b4`), as far as it starts agents or
 * answers for a person.
 *
 * kit-research `orca-ade-vs-kit` measured that `claude -p` counts toward the hourly limit on agent
 * starts while `orca orchestration worker-start --agent codex` counted as none. These start one:
 *   - `orca orchestration worker-start`, unless `--terminal` reuses an agent that already runs;
 *   - `orca worktree create --agent <id>`, `orca agent launch` and `orca automations run`.
 *
 * They are counted, not refused: the owner chose that on 2026-12-25, so Orca's orchestration works
 * as intended and a runaway loop stops.
 *
 * `orca orchestration approve` answers a worker's permission prompt. Orca lets an agent do it when a
 * setting is on. An answer from an agent is not a person's (ADR-0013), so it is refused; `deny` passes.
 *
 * Pure. Read through the carriers in `gate-bash-carriers`.
 */
import { type CommandReader, readThroughCarriers } from "./gate-bash-carriers.js";
import { bin } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";

/** The binaries: the app's command, its name on Linux outside Orca's terminals, and a dev checkout's. */
const BINARIES = new Set(["orca", "orca-ide", "orca-dev"]);

/** Whether `word` runs Orca's command line. */
export const isOrca = (word: string): boolean =>
  BINARIES.has(bin(word).replace(/\.(?:cmd|ps1|bat)$/, ""));

/** Whether the arguments hold the two words of a command next to each other. */
const verb = (args: readonly string[], noun: string, action: string): boolean =>
  args.some((a, i) => a === noun && args[i + 1] === action);

const option = (args: readonly string[], name: string): boolean =>
  args.some((a) => a === name || a.startsWith(`${name}=`));

/** Whether these arguments of `orca` start an agent. */
export function orcaStartsAgent(args: readonly string[]): boolean {
  if (option(args, "--help")) return false;
  if (verb(args, "orchestration", "worker-start")) return !option(args, "--terminal");
  if (verb(args, "worktree", "create")) return option(args, "--agent");
  return verb(args, "agent", "launch") || verb(args, "automations", "run");
}

const APPROVES: CommandReader<true> = {
  isTarget: isOrca,
  read: (_head, args) => (verb(args, "orchestration", "approve") ? true : null),
};

/** The refusal for answering another agent's permission prompt with yes, or null. */
export function orcaApprovalRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions];
  if (!texts.some((t) => readThroughCarriers(t, APPROVES))) return null;
  return {
    reason:
      "answers another agent's permission prompt with yes (orca orchestration approve); that prompt " +
      "asks a person, and an agent's answer is not a person's (fail-closed)",
    refusal: "answers a permission prompt",
  };
}
