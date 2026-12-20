/**
 * Whether a default branch requires a review that the pull request's author cannot give.
 *
 * "Protected" alone says nothing about review. A branch can be protected, require a pull
 * request and still require 0 approvals. Then any identity with write access merges its own
 * pull request once checks pass, and an agent acting under the owner's account merges work
 * nobody reviewed. A merge that someone waved through without reading is not a review either,
 * so kit reports what the rules enforce, not what people are expected to do.
 *
 * Pure: the caller fetches the active rules and, when readable, classic protection.
 */
import { describeApprovers, type AgentApprover } from "./agent-approval-policy.js";
import type { AgentSession } from "./agent-session.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "default branch required reviews";

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : null;
}

/** Required approvals from `GET /repos/{o}/{r}/rules/branches/{b}`, or null if no PR rule. */
export function approvalsFromRules(rules: unknown): number | null {
  if (!Array.isArray(rules)) return null;
  let best: number | null = null;
  for (const rule of rules) {
    const r = record(rule);
    if (r?.type !== "pull_request") continue;
    const n = count(record(r.parameters)?.required_approving_review_count) ?? 0;
    best = best === null ? n : Math.max(best, n);
  }
  return best;
}

/** Required approvals from classic protection's `required_pull_request_reviews`, if read. */
export function approvalsFromClassic(reviews: unknown): number | null {
  return count(record(reviews)?.required_approving_review_count);
}

/**
 * The row when a repository lets an agent post an approving review (src/agent-approval-policy.ts).
 * GitHub counts it as one approval: with one required, a change can merge with no person approving.
 */
function withAgentApprovers(
  branch: string,
  required: number,
  agents: AgentApprover[],
): SecurityCheckResult {
  const who = describeApprovers(agents);
  if (required >= 2) {
    return {
      category: "exposure",
      name: NAME,
      status: "pass",
      detail: `${branch}: ${required} approval(s) required; one of them can be an agent's: ${who}`,
    };
  }
  return {
    category: "exposure",
    name: NAME,
    status: "warn",
    severity: "medium",
    detail:
      `${branch}: 1 approval required, and an agent can give it: ${who}. GitHub counts that ` +
      "approval, so a change on those paths can merge with no person approving",
    suggestion:
      "require 2 approvals in GitHub, or give those paths a person in the policy (seats) so the agent's approval is not the only one",
  };
}

export function reviewRequirement(
  branch: string,
  fromRules: number | null,
  fromClassic: number | null,
  agents: AgentApprover[] = [],
): SecurityCheckResult {
  const known = [fromRules, fromClassic].filter((n): n is number => n !== null);
  if (known.length === 0) {
    return {
      category: "exposure",
      name: NAME,
      status: "warn",
      detail:
        `unverified: ${branch} has no active ruleset that requires a pull request, and ` +
        "classic protection's review settings are not readable with this token (admin only)",
      didNotRun: true,
    };
  }
  const required = Math.max(...known);
  if (required === 0) {
    return {
      category: "exposure",
      name: NAME,
      status: "warn",
      severity: "medium",
      detail:
        `${branch}: 0 approvals required. Any identity with write access can merge its own ` +
        "pull request, including an agent acting under the owner's account",
      suggestion:
        "require at least 1 approval, and give agents an identity of their own (a reviewer " +
        "account or GitHub App), so the author's identity cannot approve its own work",
    };
  }
  if (agents.length > 0) return withAgentApprovers(branch, required, agents);
  return {
    category: "exposure",
    name: NAME,
    status: "pass",
    detail:
      `${branch}: ${required} approval(s) required. Bypass lists are not visible to a ` +
      "read token, so whether admins can skip the rule is not checked",
  };
}

/** Ids of the rulesets whose pull-request rule applies to the branch, at most five. */
export function pullRequestRulesetIds(rules: unknown): number[] {
  if (!Array.isArray(rules)) return [];
  const ids = rules
    .map(record)
    .filter((r) => r?.type === "pull_request")
    .map((r) => count(r?.ruleset_id))
    .filter((id): id is number => id !== null && id > 0);
  return [...new Set(ids)].slice(0, 5);
}

const BYPASS_MODES = new Set(["always", "pull_requests_only"]);

/** `current_user_can_bypass` from `GET /repos/{o}/{r}/rulesets/{id}`, when the caller may skip it. */
export function callerBypass(ruleset: unknown): string | null {
  const mode = record(ruleset)?.current_user_can_bypass;
  return typeof mode === "string" && BYPASS_MODES.has(mode) ? mode : null;
}

const BYPASS_SUGGESTION =
  "give agents an identity of their own (a GitHub App or machine user) that is not on the " +
  "ruleset's bypass list, so the required review binds them";

/**
 * A required review binds nobody who can bypass it. GitHub tells the caller whether it can; when
 * an agent works under the same identity (the owner's token, as is common), the agent merges
 * without the review the rule asks for.
 *
 * Outside an agent session that is a warning about what an agent could do. Inside one
 * (`agent-session.ts`: Claude Code or Codex) the agent running this check holds that identity
 * now, so the row fails: nothing in the forge stops it merging its own pull request
 * (kit-research `uzi-dark-factory-vs-kit`). High, as the other agent-session exposure fails
 * (an ungated session, an allow rule that overrides kit's deny rules): each is an agent action
 * the control meant to hold it does not hold.
 */
export function withCallerBypass(
  row: SecurityCheckResult,
  branch: string,
  bypass: string | null,
  session?: AgentSession,
): SecurityCheckResult {
  if (bypass === null || row.status !== "pass") return row;
  const detail =
    `${branch}: the identity this token belongs to can bypass the required review ` +
    `(${bypass}). An agent working under this identity merges without that review`;
  if (session) {
    return {
      category: "exposure",
      name: NAME,
      status: "fail",
      severity: "high",
      detail:
        `${detail}. This check runs in a ${session} session under that identity, so the ` +
        "agent running it can merge without the review now",
      suggestion: BYPASS_SUGGESTION,
    };
  }
  return {
    category: "exposure",
    name: NAME,
    status: "warn",
    severity: "low",
    detail,
    suggestion: BYPASS_SUGGESTION,
  };
}
