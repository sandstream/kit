/**
 * Whether an unattended agent may start in a worker's checkout: kit's gates for that agent are in
 * force there, and the agent can finish what it starts. `kit pr-worker run` asks before
 * `follow-up.mjs` starts, so a refusal claims no repair and uses up no attempt.
 *
 * Per agent, with the readers `kit check` and `kit posture` use:
 *   - claude: `gate-bash` and `gate-env` wired and able to start, hooks not turned off;
 *   - codex: `gate-bash` wired and able to start, the project and the hook trusted by the person
 *     (Codex stores both, so kit can see that it has not happened yet), and network access in the
 *     sandbox, without which a repair can never be pushed;
 *   - agy: kit's hook in `.agents/hooks.json`. kit reads no trust for it, and `status` says that.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { codexLayers } from "./agent-codex-approvals.js";
import { hookCommandProblems } from "./agent-config-hook-liveness.js";
import { gateLiveness, installAllInstallGates } from "./agent-config.js";
import { antigravityGate } from "./agent-gate-contracts.js";
import { checkHooksDisabled } from "./check-hooks-disabled.js";
import { codexActivationSteps, codexGateStatus } from "./codex-hook-trust.js";
import { gateIdentityFacts, identifyGate } from "./gate-identity.js";
import { gateItems, type PostureItem } from "./posture.js";
import type { WorkerAgent } from "./pr-worker.js";

const FOLDERS: Record<WorkerAgent, string> = { codex: ".codex", claude: ".claude", agy: ".agents" };

/** Wire kit's gates in a clone that was made for `agent`. Null, or why it failed. */
export async function wireGates(checkout: string, agent: WorkerAgent): Promise<string | null> {
  // The installers wire an agent whose folder is there; this checkout is for exactly this agent.
  mkdirSync(join(checkout, FOLDERS[agent]), { recursive: true });
  const failed = (await installAllInstallGates(checkout)).filter(
    (e) => e.result.action === "failed",
  );
  return failed.length === 0
    ? null
    : failed.map((e) => `${e.agent}: ${e.result.detail ?? e.result.file}`).join("; ");
}

type Reader = (root: string, home: string, env: NodeJS.ProcessEnv) => string | null;

/** What a person does about gates that are missing or cannot start. */
function rewire(problem: string, agent: WorkerAgent): string {
  return `${problem}. Run \`kit pr-worker install ${agent}\` again at the root of your own clone; it wires them`;
}

/** Why a gate that this agent needs is not in force, as `kit posture` lists it. */
function notInForce(harness: string, gates: string[], items: PostureItem[]): string | null {
  for (const gate of gates) {
    const item = items.find((i) => i.id === `gate.${harness}.${gate}`);
    if (!item) return `kit's ${gate} is not wired there`;
    if (!item.in_force) return item.reason ?? `kit's ${gate} is not in force there`;
  }
  return null;
}

/**
 * Why a wired command does not start kit, or null when kit can name the entrypoint it starts. What
 * cannot be read or named is a problem: this asks for a yes, not for the absence of a no.
 */
function notKit(command: string): string | null {
  const [problem] = hookCommandProblems(command);
  if (problem) return problem;
  const gate = identifyGate(command);
  return gate.kit ? null : `the hook does not start kit (${gate.target}): ${gate.why}`;
}

const claudeProblem: Reader = (root, home, env) => {
  const off = checkHooksDisabled(root, { home, env });
  if (off.status === "fail") return off.detail;
  const [other] = gateIdentityFacts(root, "unknown", home).notKit;
  const why =
    notInForce("claude-code", ["gate-bash", "gate-env"], gateItems(root, home, env)) ??
    (other ? `the hook does not start kit (${other.target}): ${other.why}` : null);
  return why && rewire(why, "claude");
};

const codexProblem: Reader = (root, home, env) => {
  const status = codexGateStatus(root, home, env);
  const shell = status?.hooks.find((h) => h.gate === "gate-bash");
  if (!status || !shell) return rewire("kit's gate-bash is not wired there", "codex");
  const broken = gateLiveness(root).problems[0] ?? notKit(shell.command);
  if (broken) return rewire(broken, "codex");
  // The last step only says how to check the others.
  const steps = codexActivationSteps(root, status).slice(0, -1);
  return steps.length > 0 ? steps.join(" ") : null;
};

const agyProblem: Reader = (root) => {
  const gate = antigravityGate(root);
  const why = "problem" in gate ? gate.problem : notKit(gate.command);
  return why && rewire(why, "agy");
};

/** Codex's `workspace-write` sandbox has no network unless its user or project config turns it on. */
function codexCannotPush(root: string, home: string, env: NodeJS.ProcessEnv): string | null {
  const values = codexLayers(root, home, env)
    .filter((l, i) => i === 0 || l.project) // the worker names no profile
    .map((l) => l.table.sandbox_workspace_write as { network_access?: unknown } | undefined)
    .flatMap((t) => (t?.network_access === undefined ? [] : [t.network_access]));
  if (values.length > 0 && values.every((v) => v === true)) return null;
  return (
    "Codex's sandbox has no network, so it cannot push a repair, and a run would only use up an " +
    "attempt. Whether Codex gets network is your decision: see docs/PR_WORKER.md"
  );
}

/** Why `agent` must not start in `checkout` now, with what to do about it, or null. */
export function agentProblem(
  checkout: string,
  agent: WorkerAgent,
  home: string,
  env: NodeJS.ProcessEnv,
): string | null {
  try {
    return findProblem(checkout, agent, home, env);
  } catch (error) {
    // A check that breaks has not said yes.
    return `kit could not check its gates for ${agent}: ${(error as Error).message}`;
  }
}

function findProblem(
  checkout: string,
  agent: WorkerAgent,
  home: string,
  env: NodeJS.ProcessEnv,
): string | null {
  const read = { claude: claudeProblem, codex: codexProblem, agy: agyProblem }[agent];
  const gate = read(checkout, home, env);
  const why = [
    gate && `kit's gates for ${agent} are not in force: ${gate}`,
    agent === "codex" && codexCannotPush(checkout, home, env),
  ].filter((x) => typeof x === "string");
  return why.length > 0 ? why.join(" Also: ") : null;
}
