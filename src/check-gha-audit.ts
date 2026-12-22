/**
 * `kit check`'s view of the repository's GitHub Actions workflows: the `kit gha-audit` workflow
 * rules (unpinned actions, pwn requests, skippable gates and the rest in src/gha-audit.ts).
 *
 * `kit check` never ran them, so a workflow that `kit gha-audit` warned on showed nothing in
 * `kit check --category security`. Only the local workflow scan runs here: it reads
 * `.github/workflows/*` and makes no network call. The branch-protection half of `kit gha-audit`
 * needs the GitHub API and stays out of `kit check`, except three rows (src/branch-protection-audit.ts
 * `checkForgeRows`): whether a GitHub default branch requires a merge queue or up-to-date branches,
 * whether too many finished pull requests wait for a person (src/ready-pull-requests.ts), and which
 * queued repairs no worker claims (src/unclaimed-repairs.ts, only with the follow-up files). They use a declared token or the GitHub CLI login selected for this repository. If neither is
 * available, the rows say "could not read".
 */
import type { SecurityCheckResult } from "./security-types.js";

export async function checkGhaWorkflows(root: string): Promise<SecurityCheckResult[]> {
  const { runGhaAudit } = await import("./gha-audit.js");
  const { checkForgeRows } = await import("./branch-protection-audit.js");
  return [...runGhaAudit(root), ...(await checkForgeRows(root))];
}
