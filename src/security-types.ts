/**
 * Core security-check result contract and verdict helper (`SecurityCheckResult`,
 * `SECURITY_CATEGORIES`, `GateOpts`, `gateStatus`).
 *
 * Extracted from `src/check-security.ts` so type-only consumers and verdict callers do not
 * depend on the 2,300-line scanner orchestrator. Zero runtime dependencies.
 */
import type { FindingSource, SourceEvidence } from "./reported-source-evidence.js";
import type { AlpineSourceEvidence } from "./check-apk-sources.js";
import type { RuleRef } from "./rules/catalog.js";
import type { ScannerEvidenceStatus } from "./check-scanner-evidence.js";
import type { SemgrepReportedMark } from "./semgrep-reported-marks.js";

/**
 * The renderable security categories, in display order.
 *
 * A LIST, not a bare union, because `printSecurityTable` renders by iterating it: a category that
 * exists in the type but not in the list is a row that gates the build and is never printed. That
 * is the false green in miniature, and deriving the type FROM the list makes it unrepresentable
 * rather than merely tested. `self-audit/*` is deliberately outside it — those results have their
 * own table.
 */
export const SECURITY_CATEGORIES = [
  "dependency",
  "exposure",
  "supply-chain",
  "secrets",
  "governance",
] as const;

export type SecurityCategory = (typeof SECURITY_CATEGORIES)[number] | `self-audit/${string}`;

export interface SecurityCheckResult extends Partial<{ hasFindings: true; scanIncomplete: true }> {
  category: SecurityCategory;
  name: string;
  status: "pass" | "fail" | "warn" | "skip";
  detail: string;
  severity?: "critical" | "high" | "medium" | "low";
  files?: string[]; // Files with issues (for secrets scan)
  suggestion?: string; // Installation or remediation instructions
  /** Vulnerable packages behind a dependency row (name and version, sanitised), for deployed-vs-branch tagging. */
  affected?: { name: string; version: string }[];
  rule?: RuleRef; // citation for the rule this check enforces (CWE/OWASP), if mapped
  /**
   * True when the check could NOT actually run (tool/binary absent, token missing,
   * scan crashed/timed out) — as opposed to running and finding an issue. The CI
   * gate fails these BY DEFAULT (scanner-health strict: green means every check
   * actually ran); `--lenient` / KIT_CI_LENIENT downgrades them back to a warning.
   * A legitimate not-applicable skip (no manifest, opt-in not enabled) is NOT
   * didNotRun — it is an honest skip.
   */
  didNotRun?: boolean;
  evidenceStatus?: ScannerEvidenceStatus;
  evidenceSources?: AlpineSourceEvidence[];
  sourceEvidence?: SourceEvidence;
  findingSources?: FindingSource[];
  reportedMarks?: SemgrepReportedMark[];
  /** Counts of physical lines or archive byte positions detected before source projection. */
  expectedLocatedFindingCount?: number;
  expectedArchiveFindingCount?: number;
  /** Findings from a report that supplies labels without physical coordinates. */
  expectedReportedFindingCount?: number;
  /**
   * An out-of-verdict advisory riding on this result. Some signals must NOT move
   * pass/fail — catalog age is a function of the wall clock, an upstream release is a
   * function of someone else's schedule — but they still need to reach a human. A
   * printed line scrolls out of the terminal; this carries the signal to the PAL
   * ledger (persistent, cross-session, counted in the statusline) without any
   * consumer having to string-match the `detail` text. `key` is the stable dedup
   * identity, so the ledger row auto-closes once the advisory stops being emitted.
   */
  advisory?: { key: string; title: string; detail: string };
  /**
   * The self-audit rule id (e.g. "R2-secret-argv") that produced this result.
   * Lets consumers (kit coverage --verify) bind evidence by the stable rule id
   * instead of the human-facing result name. Only set on self-audit results.
   */
  ruleId?: string;
  /**
   * True when the scan behind this row did not look at this repository (bumblebee's `baseline`
   * profile reads the machine's package roots). Its pass is no evidence for a repository control.
   */
  outsideRepository?: true;
  /** Other advisory ids (CVE/GHSA) the scanner reported for the same vulnerability. */
  aliases?: string[];
}

export interface GateOpts {
  /** Downgrade a didNotRun result back to a warning (pre-3.3 behavior). */
  lenient?: boolean;
  /** Fail on ANY warning, including findings the check actually produced. */
  failOnWarning?: boolean;
}

/**
 * The effective gate status for a security result under kit's scanner-health-STRICT
 * default: a check that could not RUN (`didNotRun`) FAILS unless `lenient`; a
 * finding-level warning (the check ran and flagged something) stays a warning unless
 * `failOnWarning`. pass/skip/fail pass through. Single source of truth so `kit check`
 * and `kit ci` gate identically. Pure + deterministic.
 */
export function gateStatus(
  r: SecurityCheckResult,
  opts: GateOpts = {},
): SecurityCheckResult["status"] {
  if (r.status !== "warn") return r.status;
  if (r.didNotRun && !opts.lenient) return "fail";
  if (opts.failOnWarning) return "fail";
  return "warn";
}
