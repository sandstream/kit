/** The files a monkey-test run needs to be right before it seeds, starts or opens anything. */
import { runnerRoleMatrixFinding } from "./monkey-test-evidence.js";
import { projectRulesReady } from "./monkey-test-rules.js";
import type { RunContext } from "./monkey-test-runner-context.js";

/** The role matrix, then the project's own rules when it has any (`monkey-test-rules.ts`). */
export async function validateRunnerInputs(context: RunContext): Promise<boolean> {
  const rolesReady = await validateRunnerRoleMatrix(context);
  const { count, finding } = await projectRulesReady(context.root);
  if (finding) context.findings.push(finding);
  if (finding || count) {
    const detail = finding?.title ?? `${count} rule(s), each with a planted fault`;
    context.steps.push({ name: "project rules", status: finding ? "fail" : "pass", detail });
  }
  return rolesReady && !finding;
}

async function validateRunnerRoleMatrix(context: RunContext): Promise<boolean> {
  const roleMatrixFinding = await runnerRoleMatrixFinding(
    context.root,
    context.env,
    context.plan.requirements.roles.required,
  );
  if (roleMatrixFinding) context.findings.push(roleMatrixFinding);
  return !roleMatrixFinding;
}
