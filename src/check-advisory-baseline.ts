/**
 * The `kit check` face of the advisory baseline: fail on new debt, and on a baseline that has
 * stopped matching reality.
 *
 * Kept separate from the mechanics in `advisory-baseline.ts` so the rules can be tested without
 * running a package manager, and so the verdict logic is readable on its own.
 */

import type { SecurityCheckResult } from "./security-types.js";
import {
  ADVISORY_BASELINE_FILE,
  baselineIsCurrent,
  detectAuditRunner,
  readBaseline,
  runAudit,
  diffAgainstBaseline,
  describeRemaining,
  worstSeverity,
  type Severity,
  type Advisory,
  type AuditOutcome,
  type Baseline,
} from "./advisory-baseline.js";
import {
  reportedFindingLabels,
  validatedFindingLabel,
  type FindingSeverity,
  type FindingSource,
} from "./reported-source-evidence.js";

const NAME = "advisory baseline";

/** kit's own severity vocabulary does not have "moderate"/"info". */
function toKitSeverity(s: Severity | null): FindingSeverity {
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "moderate") return "medium";
  return "low";
}

function advisorySources(advisories: Advisory[], file?: string): FindingSource[] {
  return advisories.map((advisory) => {
    const name = validatedFindingLabel(advisory.package);
    return {
      severity: toKitSeverity(advisory.severity),
      ...(name && { package: { ecosystem: "npm", name } }),
      evidence: reportedFindingLabels(file, advisory.id),
    };
  });
}

function incompleteAudit(
  base: Omit<SecurityCheckResult, "status" | "detail">,
  baseline: Baseline,
  outcome: AuditOutcome,
): SecurityCheckResult {
  const { added } = diffAgainstBaseline(outcome.advisories, baseline);
  const known = added.length === 0 ? "" : `. ${added.length} confirmed new advisory(ies)`;
  return {
    ...base,
    status: "fail",
    severity: added.length > 0 ? toKitSeverity(worstSeverity(added)) : "medium",
    didNotRun: true,
    scanIncomplete: true,
    ...(added.length > 0 && {
      hasFindings: true,
      findingSources: advisorySources(added, outcome.lockfile),
    }),
    detail: (outcome.error ?? "audit coverage is unverified") + known,
  };
}

export async function checkAdvisoryBaseline(
  root: string,
  audit = runAudit,
): Promise<SecurityCheckResult> {
  const base: Omit<SecurityCheckResult, "status" | "detail"> = {
    category: "dependency",
    name: NAME,
  };

  const snapshot = readBaseline(root);
  if (snapshot.status === "missing") {
    // Opt-in by construction: without a committed baseline there is no "new" to compare against.
    // A skip with the command to adopt it, not a warning about a choice nobody has made yet.
    return {
      ...base,
      status: "skip",
      detail: `no ${ADVISORY_BASELINE_FILE} — freeze today's debt with \`kit security advisories --accept\``,
    };
  }
  if (snapshot.status !== "complete")
    return {
      ...base,
      status: "fail",
      severity: "high",
      didNotRun: true,
      evidenceStatus: snapshot.status,
      detail: snapshot.reason,
      suggestion: "Restore or correct the advisory baseline before re-running the check.",
    };

  if (["1", "true", "yes"].includes((process.env.KIT_AIRGAP ?? "").trim().toLowerCase())) {
    return {
      ...base,
      status: "skip",
      detail: "air-gap posture: an advisory audit needs the registry",
    };
  }

  const runner = await detectAuditRunner(root);
  if (!runner) {
    return { ...base, status: "skip", detail: "no lockfile — nothing to audit against" };
  }

  const outcome = audit(root, runner);
  if (!baselineIsCurrent(root, snapshot))
    return {
      ...base,
      status: "fail",
      severity: "medium",
      didNotRun: true,
      scanIncomplete: true,
      evidenceStatus: "stale",
      detail: "The advisory baseline changed during the audit.",
      ...(outcome.advisories.length > 0 && {
        hasFindings: true,
        findingSources: advisorySources(outcome.advisories, outcome.lockfile),
      }),
    };
  const baseline = snapshot.baseline;
  base.evidenceStatus = outcome.evidenceStatus;
  if (
    outcome.error ||
    (outcome.evidenceStatus !== "complete" && outcome.evidenceStatus !== "complete-empty")
  )
    return incompleteAudit(base, baseline, outcome);

  return completeAudit(base, baseline, outcome);
}

function completeAudit(
  base: Omit<SecurityCheckResult, "status" | "detail">,
  baseline: Baseline,
  outcome: AuditOutcome,
): SecurityCheckResult {
  const { added, stale, remaining } = diffAgainstBaseline(outcome.advisories, baseline);
  const newSources = advisorySources(added, outcome.lockfile);
  const staleSources = advisorySources(stale, ADVISORY_BASELINE_FILE).map((finding) => ({
    ...finding,
    severity: "low" as const,
  }));

  if (added.length > 0) {
    const worst = worstSeverity(added);
    const list = added
      .slice(0, 3)
      .map((a) => `${a.package} ${a.id} (${a.severity})`)
      .join("; ");
    return {
      ...base,
      status: "fail",
      severity: toKitSeverity(worst),
      hasFindings: true,
      findingSources: [...newSources, ...staleSources],
      detail: `${added.length} NEW advisory(ies) since the baseline: ${list}${added.length > 3 ? `; +${added.length - 3}` : ""} — known debt: ${describeRemaining(remaining)}`,
      suggestion:
        "Fix or upgrade the dependency. If it must ship as known debt, record it deliberately: `kit security advisories --accept`.",
    };
  }

  if (stale.length > 0) {
    // The rule that keeps the file honest. Without it the list only grows, and a baseline nobody
    // prunes turns the gate into decoration.
    return {
      ...base,
      status: "fail",
      severity: "low",
      evidenceStatus: base.evidenceStatus === "complete-empty" ? "complete" : base.evidenceStatus,
      hasFindings: true,
      findingSources: staleSources,
      detail: `${stale.length} baseline entr${stale.length === 1 ? "y no longer applies" : "ies no longer apply"} (${stale
        .slice(0, 3)
        .map((s) => s.id)
        .join(", ")}${stale.length > 3 ? ", …" : ""}) — the file may only shrink`,
      suggestion:
        "The advisory is gone, so the line must go with it: `kit security advisories --accept` prunes it. Fixing a vulnerability and pruning its line belong in the same commit.",
    };
  }

  return {
    ...base,
    status: "pass",
    detail: `no new advisories (${outcome.manager}); known debt: ${describeRemaining(remaining)}`,
  };
}
