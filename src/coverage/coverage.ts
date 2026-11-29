/**
 * kit coverage - maps kit's deterministic checks to the vendored OWASP ASVS L2
 * subset and buckets each control by how kit relates to it.
 *
 * This module is PURE (no IO, no network, no clock): given the static ASVS
 * subset and the static mapping below, it produces a deterministic report. That
 * makes it fixture-testable and means `kit coverage` says the same thing on
 * every machine, every run.
 *
 * Buckets:
 *   AUTO   - kit runs a deterministic check that produces evidence for this
 *            control. AUTO is NOT "compliant": kit verifies the specific,
 *            mechanical slice the check covers, which is usually narrower than
 *            the full normative requirement. The `rationale` says what slice.
 *   GAP    - squarely inside kit's deterministic, local, static scope, but kit
 *            has no check for it yet. An honest hole, surfaced on purpose.
 *   MANUAL - in scope conceptually but inherently needs a human (design review,
 *            privacy-law judgement, HSM attestation). kit cannot verify it.
 *   NA     - adjacent to kit but outside its reach (runtime/DAST/front-end), kept
 *            with an explicit reason so the boundary of kit's reach is visible.
 *
 * Evidence anchors reuse the citations co-located with the checks in
 * src/rules/catalog.ts (CWE / OWASP Top 10 / kit-native self-audit rules), so a
 * control's citations stay in lockstep with the checks that back it.
 */

import { ASVS_L2_SUBSET, ASVS_VERSION, ASVS_SOURCE, ASVS_SOURCE_URL } from "./asvs-l2.js";
import type { AsvsRequirement } from "./asvs-l2.js";
import { ruleForCheck, ruleForSelfAudit, type RuleRef } from "../rules/catalog.js";
import type { SecurityCheckResult } from "../check-security.js";

export type Bucket = "auto" | "gap" | "manual" | "na";

/**
 * Live evidence state for an AUTO control, bound to the ACTUAL latest result of its
 * backing checks (only set when `kit coverage --verify` passes results in):
 *   verified - a repository backing check passed, with no failed or incomplete backing checks
 *   failing  - a backing check failed
 *   unrun    - no backing check passed for this repository, or a backing check provided
 *              incomplete or stale evidence
 * Without results the field is undefined and AUTO means only "a check is mapped".
 */
export type EvidenceState = "verified" | "failing" | "unrun";

/**
 * Mapping-id → actual checkSecurity result name, for the few ids that name a kit
 * concept rather than a literal result. EXACT, curated equivalences only — broad
 * category matching is deliberately NOT done (any passing result in a category
 * would "verify" unrelated controls: a new false-green class).
 */
export const CHECK_ID_ALIASES: Record<string, string> = {
  "supply-chain": "bumblebee (supply-chain)",
  "scan-transcripts": "agent transcripts",
};

/**
 * A backing row's status as evidence. Incomplete or stale scanner evidence blocks verification
 * even when another backing row passed.
 */
export type EvidenceStatus = SecurityCheckResult["status"] | "incomplete";

const EVIDENCE_PRIORITY: Record<EvidenceStatus, number> = {
  skip: 0,
  warn: 1,
  pass: 2,
  incomplete: 3,
  fail: 4,
};

function strongerEvidence(
  current: EvidenceStatus | undefined,
  next: EvidenceStatus,
): EvidenceStatus {
  return current === undefined || EVIDENCE_PRIORITY[next] > EVIDENCE_PRIORITY[current]
    ? next
    : current;
}

/** Fold a control's backing-check statuses into one evidence state. */
export function evidenceFor(checks: string[], byKey: Map<string, EvidenceStatus>): EvidenceState {
  let sawPass = false;
  let sawIncomplete = false;
  for (const c of checks) {
    const direct = byKey.get(c);
    const alias = CHECK_ID_ALIASES[c];
    const alternate = alias === undefined ? undefined : byKey.get(alias);
    const st = alternate === undefined ? direct : strongerEvidence(direct, alternate);
    if (st === "fail") return "failing"; // any failing backing check ⇒ not covered
    if (st === "pass") sawPass = true;
    if (st === "incomplete") sawIncomplete = true;
  }
  return sawPass && !sawIncomplete ? "verified" : "unrun";
}

/** Treat an otherwise complete pass from outside this repository as a skip. */
function evidenceStatus(r: SecurityCheckResult): EvidenceStatus {
  if (r.status === "fail") return "fail";
  if (r.didNotRun || r.hasFindings || r.scanIncomplete) return "incomplete";
  const state = r.evidenceStatus;
  if (state !== undefined && state !== "complete" && state !== "complete-empty") return "incomplete";
  if (r.outsideRepository && r.status === "pass") return "skip";
  return r.status;
}

/**
 * Index results for evidence binding: by result name AND by self-audit rule id
 * (e.g. "R2-secret-argv"), so the mapping can cite stable rule ids. Retain
 * failed and incomplete evidence for repeated keys in either order.
 */
export function indexResults(results: SecurityCheckResult[]): Map<string, EvidenceStatus> {
  const byKey = new Map<string, EvidenceStatus>();
  for (const r of results) {
    const st = evidenceStatus(r);
    byKey.set(r.name, strongerEvidence(byKey.get(r.name), st));
    if (r.ruleId) byKey.set(r.ruleId, strongerEvidence(byKey.get(r.ruleId), st));
  }
  return byKey;
}

/** One row of the static control -> kit relationship mapping. */
interface MappingEntry {
  bucket: Bucket;
  /**
   * kit evidence ids that back this control: security-check names (see
   * check-security.ts), self-audit rule ids (R1..R12), scanner names, or kit
   * command names. Empty for MANUAL / NA (kit produces no deterministic evidence).
   */
  checks: string[];
  /** Honest, specific reason for the bucket - what kit does or does not verify. */
  rationale: string;
}

/**
 * Static mapping keyed by ASVS id. Every id in ASVS_L2_SUBSET must appear here
 * exactly once and every key here must be a real subset id - both directions are
 * enforced by coverage.test.ts so the map cannot rot.
 */
const MAPPING: Record<string, MappingEntry> = {
  "V1.1.2": {
    bucket: "manual",
    checks: [],
    rationale:
      "Threat modeling is a human design activity; kit runs no deterministic check that can observe whether it happened.",
  },
  "V2.10.4": {
    bucket: "auto",
    checks: [
      "secrets scan",
      ".env gitignored",
      "scan-staged",
      "scan-build",
      "agent-audit",
      "R2-secret-argv",
    ],
    rationale:
      "kit scans source, staged diffs, build artifacts, and agent/MCP configs for hard-coded credentials and ensures .env is gitignored.",
  },
  "V6.4.1": {
    bucket: "auto",
    checks: ["secrets", "secrets validate", "agent-audit"],
    rationale:
      "kit resolves secrets from a vault rather than plaintext .env and flags plaintext secrets in configs; it does not audit the vault's own access controls.",
  },
  "V6.4.2": {
    bucket: "manual",
    checks: [],
    rationale:
      "Whether key material stays inside an isolated security module (HSM/KMS) is an infrastructure attestation kit cannot observe locally.",
  },
  "V7.1.1": {
    bucket: "auto",
    checks: ["scan-transcripts", "R2-secret-argv"],
    rationale:
      "kit scans agent transcripts and prompt caches for leaked credentials and self-audits that secrets are never interpolated into error/log output.",
  },
  "V7.1.2": {
    bucket: "manual",
    checks: [],
    rationale:
      "Whether a value counts as privacy-sensitive under applicable law is a human judgement; kit cannot classify domain data deterministically.",
  },
  "V7.3.1": {
    bucket: "gap",
    checks: [],
    rationale:
      "Log-injection encoding in the target app is statically checkable in principle, but kit has no check for it yet (kit only self-audits its own output escaping via R7).",
  },
  "V10.3.2": {
    bucket: "auto",
    checks: [
      "pinned versions",
      "package-lock.json",
      "supply-chain",
      "socket scan",
      "guarddog (malware)",
      "R6-dynamic-import",
    ],
    rationale:
      "kit verifies pinned versions and a committed lockfile, triages install scripts / dep-confusion / slopsquat, and scans dependencies for malware.",
  },
  "V14.1.1": {
    bucket: "auto",
    checks: ["gha-audit"],
    rationale:
      "Partial: kit lints CI workflows for unpinned actions and pwn-request patterns. It does not verify build reproducibility, so this slice is narrower than the full control.",
  },
  "V14.1.5": {
    bucket: "gap",
    checks: [],
    rationale:
      "kit makes its OWN audit log tamper-evident (HMAC anchor, R9) but has no check that verifies the integrity of the target project's security-relevant configuration.",
  },
  "V14.2.1": {
    bucket: "auto",
    checks: ["npm audit", "pip-audit", "trivy container scan", "trivy fs (jvm)", "scan", "sbom"],
    rationale:
      "kit runs dependency checkers (npm/pip audit, trivy) and merges external scanners (osv/snyk/grype) into one verdict; it can emit an SBOM of the resolved tree.",
  },
  "V14.2.4": {
    bucket: "auto",
    checks: ["supply-chain", "socket scan", "guarddog (malware)", "security policy"],
    rationale:
      "kit detects dependency-confusion and typosquat (slopsquat) candidates and can enforce a dependency allowlist of trusted sources.",
  },
  "V14.4.1": {
    bucket: "na",
    checks: [],
    rationale:
      "Inspecting live HTTP response headers needs a running app (DAST); kit is a local, static, zero-egress tool and does not make requests.",
  },
  "V8.2.2": {
    bucket: "na",
    checks: [],
    rationale:
      "What a page writes to browser storage is a client-runtime behaviour; kit performs no runtime/front-end execution analysis.",
  },
};

export interface CoverageEntry {
  requirement: AsvsRequirement;
  bucket: Bucket;
  /** kit evidence ids backing the control (see MappingEntry.checks). */
  checks: string[];
  /** Honest reason for the bucket. */
  rationale: string;
  /** Citations resolved from src/rules/catalog.ts for the backing checks, deduped. */
  citations: RuleRef[];
  /** Live evidence state (AUTO only, and only when --verify passed results). */
  evidence?: EvidenceState;
}

export interface CoverageSummary {
  total: number;
  auto: number;
  gap: number;
  manual: number;
  na: number;
  /** Set only under --verify: how the AUTO controls' backing checks actually fared. */
  autoVerified?: number;
  autoFailing?: number;
  autoUnrun?: number;
}

export interface CoverageReport {
  asvsVersion: string;
  source: string;
  sourceUrl: string;
  /** Loud one-line honesty disclaimer; never claims compliance/certification. */
  disclaimer: string;
  summary: CoverageSummary;
  sections: { section: string; entries: CoverageEntry[] }[];
}

/** Resolve catalog citations for a set of check ids, deduped by citation id. */
export function citationsFor(checks: string[]): RuleRef[] {
  const out: RuleRef[] = [];
  const seen = new Set<string>();
  for (const id of checks) {
    const ref = ruleForCheck(id) ?? ruleForSelfAudit(id);
    if (ref && !seen.has(ref.id)) {
      seen.add(ref.id);
      out.push(ref);
    }
  }
  return out;
}

/**
 * Build the flat list of coverage entries, in ASVS_L2_SUBSET order. Throws if a
 * subset control has no mapping - a loud failure beats silently dropping a
 * control from the evidence map.
 */
export function buildCoverageEntries(
  byName?: Map<string, EvidenceStatus>,
): CoverageEntry[] {
  return ASVS_L2_SUBSET.map((requirement) => {
    const mapping = MAPPING[requirement.id];
    if (!mapping) {
      throw new Error(`coverage: ASVS ${requirement.id} is in the subset but has no mapping`);
    }
    return {
      requirement,
      bucket: mapping.bucket,
      checks: [...mapping.checks],
      rationale: mapping.rationale,
      citations: citationsFor(mapping.checks),
      // Bind AUTO controls to the ACTUAL latest backing-check results when provided,
      // so "auto" is not read as "passing" without evidence.
      ...(byName && mapping.bucket === "auto"
        ? { evidence: evidenceFor(mapping.checks, byName) }
        : {}),
    };
  });
}

/** Tally buckets across a list of entries. Pure. */
export function summarize(entries: CoverageEntry[]): CoverageSummary {
  const summary: CoverageSummary = { total: entries.length, auto: 0, gap: 0, manual: 0, na: 0 };
  for (const e of entries) summary[e.bucket]++;
  // When AUTO controls carry live evidence (--verify), tally how they actually fared.
  const bound = entries.filter((e) => e.bucket === "auto" && e.evidence);
  if (bound.length > 0) {
    summary.autoVerified = bound.filter((e) => e.evidence === "verified").length;
    summary.autoFailing = bound.filter((e) => e.evidence === "failing").length;
    summary.autoUnrun = bound.filter((e) => e.evidence === "unrun").length;
  }
  return summary;
}

/**
 * The loud honesty disclaimer. Deliberately avoids the words "compliant" and
 * "certified": kit maps evidence, it does not attest to compliance. This string
 * is asserted in tests to keep the brand promise (green = honest) enforced.
 */
export function honestyDisclaimer(summary: CoverageSummary): string {
  const base =
    `Evidence map, not a compliance attestation: kit auto-verifies ${summary.auto} of the ` +
    `${summary.total} OWASP ASVS ${ASVS_VERSION} L2 controls it maps ` +
    `(${summary.gap} gap, ${summary.manual} manual, ${summary.na} n/a). ` +
    `It does not assess the full standard and is not a substitute for a GRC tool ` +
    `(e.g. Vanta, Drata) - feed this evidence to one.`;
  // Bound to live results (--verify): a mapped AUTO control is not the same as a
  // PASSING one, so report how the backing checks actually fared this run.
  if (summary.autoVerified !== undefined) {
    return (
      base +
      ` This run (--verify): ${summary.autoVerified} verified-passing, ${summary.autoFailing} FAILING, ` +
      `${summary.autoUnrun} unverified of the ${summary.auto} mapped AUTO controls — mapped is not passing.`
    );
  }
  // UNBOUND run. Without this line a reader sees a green AUTO next to "secrets are not
  // stored in clear text" and reasonably concludes kit checked it HERE — it checked only
  // that a check is mapped to it. Same "mapped is not passing" rule as the bound branch,
  // stated on the surface that omits the evidence rather than only on the one that has it.
  return (
    base +
    ` AUTO here means a check is MAPPED to the control, not that it ran on this machine —` +
    ` run 'kit coverage --verify' to bind each one to a live result (verified / FAILING / unverified).`
  );
}

/**
 * Build the full structured report (the --json payload). Pure + deterministic.
 *
 * Pass `results` (from `checkSecurity()` and/or `runSelfAudit()`) to bind AUTO
 * controls to their ACTUAL latest backing-check status. Without results the map
 * is static — AUTO means "a check is mapped", not "the check passed".
 */
export function buildCoverageReport(results?: SecurityCheckResult[]): CoverageReport {
  const byKey = results ? indexResults(results) : undefined;
  const entries = buildCoverageEntries(byKey);
  const summary = summarize(entries);

  // Group by section, preserving first-seen section order from the subset.
  const order: string[] = [];
  const bySection = new Map<string, CoverageEntry[]>();
  for (const e of entries) {
    const section = e.requirement.section;
    const bucket = bySection.get(section);
    if (bucket) bucket.push(e);
    else {
      order.push(section);
      bySection.set(section, [e]);
    }
  }

  return {
    asvsVersion: ASVS_VERSION,
    source: ASVS_SOURCE,
    sourceUrl: ASVS_SOURCE_URL,
    disclaimer: honestyDisclaimer(summary),
    summary,
    sections: order.map((section) => ({ section, entries: bySection.get(section)! })),
  };
}

const BUCKET_LABEL: Record<Bucket, string> = {
  auto: "AUTO",
  gap: "GAP",
  manual: "MANUAL",
  na: "N/A",
};

const EVIDENCE_LABEL: Record<EvidenceState, string> = {
  verified: "verified",
  failing: "FAILING",
  unrun: "unverified",
};

/**
 * Render the report as a deterministic plain-text table grouped by ASVS section.
 * `color` wraps a bucket label for the terminal; default is identity so the
 * output is plain (and test-comparable) unless a colorizer is supplied.
 */
export function formatCoverageText(
  report: CoverageReport,
  color: (bucket: Bucket, label: string) => string = (_b, label) => label,
): string {
  const lines: string[] = [];
  lines.push(`kit coverage - OWASP ASVS ${report.asvsVersion} L2 (curated subset)`);
  lines.push(report.sourceUrl);
  lines.push("");
  lines.push(`! ${report.disclaimer}`);
  lines.push("");

  for (const { section, entries } of report.sections) {
    lines.push(section);
    for (const e of entries) {
      const label = color(e.bucket, BUCKET_LABEL[e.bucket].padEnd(6));
      lines.push(`  ${label} ${e.requirement.id.padEnd(9)} ${e.requirement.text}`);
      if (e.checks.length > 0) {
        const state = e.evidence ? `  [${EVIDENCE_LABEL[e.evidence]}]` : "";
        lines.push(`         evidence: ${e.checks.join(", ")}${state}`);
      }
      lines.push(`         ${e.rationale}`);
    }
    lines.push("");
  }

  const s = report.summary;
  lines.push(
    `Summary: ${s.auto} auto · ${s.gap} gap · ${s.manual} manual · ${s.na} n/a (of ${s.total} mapped controls)`,
  );
  if (s.autoVerified !== undefined) {
    lines.push(
      `Live (--verify): ${s.autoVerified} verified · ${s.autoFailing} FAILING · ${s.autoUnrun} unverified (of ${s.auto} auto)`,
    );
  }
  return lines.join("\n");
}
