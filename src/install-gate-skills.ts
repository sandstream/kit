/**
 * The gate's second look at a Skills CLI install: once the repositories passed triage, the skills in
 * them are read before the command runs.
 */
import { triageSkillSource } from "./skill-source-triage.js";
import { sourceLabel, type SkillSource } from "./skill-sources.js";
import type { GateDeps, GateVerdict } from "./triage-gate.js";
import { runTriage } from "./triage.js";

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
