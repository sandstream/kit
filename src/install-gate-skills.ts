/**
 * The gate for the Skills CLI: which repositories a command fetches skills from, and the reading of
 * those skills once the repositories themselves passed triage. `skills update` counts as an install,
 * since it puts new files where the agent loads them; it passed the gate unread before.
 */
import { installDirectory } from "./install-gate-bare.js";
import { lockSources } from "./skill-lock-sources.js";
import { triageSkillSource } from "./skill-source-triage.js";
import {
  mergeSources,
  sourceLabel,
  type SkillsCommand,
  type SkillSource,
} from "./skill-sources.js";
import type { GateDeps, GateVerdict } from "./triage-gate.js";
import { runTriage } from "./triage.js";

/** Each repository costs a fetch and a triage while the agent waits. */
const MAX_REPOS = 10;
/** An assignment that moves the user's lock file to a place this gate does not see. */
const MOVES_LOCK = /(?:^|[\s;&|(])(?:HOME|USERPROFILE|XDG_STATE_HOME)=/;

export type SkillsPlan = { sources: SkillSource[] } | { refused: string };

const refuse = (command: SkillsCommand, why: string): SkillsPlan => ({
  refused: `skills ${command.kind === "restore" ? "install" : command.kind}: ${why}, so kit cannot read the skills it fetches (fail-closed)`,
});

/** Every repository the commands fetch skills from, or why kit cannot tell. */
export function skillsPlan(
  commands: readonly SkillsCommand[],
  text: string,
  cwd: string | undefined,
  globalLock?: string,
): SkillsPlan {
  const sources: SkillSource[] = [];
  for (const command of commands) {
    if (command.kind === "add") {
      sources.push(...command.sources);
      continue;
    }
    if (cwd === undefined || MOVES_LOCK.test(text))
      return refuse(command, "its folder is not known");
    const where = installDirectory(text, cwd, []);
    if ("unresolved" in where)
      return refuse(command, `its folder is not known (${where.unresolved})`);
    const locked = lockSources(command, where.dir, globalLock);
    if ("refused" in locked) return refuse(command, locked.refused);
    sources.push(...locked.sources);
  }
  const merged = mergeSources(sources);
  if (merged.length <= MAX_REPOS) return { sources: merged };
  return refuse(commands[0]!, `it fetches ${merged.length} repositories, more than ${MAX_REPOS}`);
}

/** Reads the skills of each source; stops at the first that does not pass. */
export async function readSkills(
  sources: readonly SkillSource[],
  deps: GateDeps | undefined,
  read: typeof triageSkillSource = triageSkillSource,
): Promise<GateVerdict[]> {
  const verdicts: GateVerdict[] = [];
  for (const source of sources) {
    verdicts.push(deps ? await answered(source, deps) : await read(source, runTriage));
    if (verdicts.at(-1)!.decision === "blocked") break;
  }
  return verdicts;
}

/** A caller with its own triage (a replay, read-only mode) answers for the skills too: no fetch. */
async function answered(source: SkillSource, deps: GateDeps): Promise<GateVerdict> {
  const target = sourceLabel(source);
  const { passed, output } = await deps.runTriage("skill", target);
  return {
    tool: `skills:${target}`,
    decision: passed ? "pass" : "blocked",
    reason: passed ? `skills of ${target} passed` : `skills of ${target} did not pass: ${output}`,
    triageType: "skill",
    triageTarget: target,
  };
}
