/**
 * The dependency audit of a pnpm, Yarn or Bun project in `kit check` (the owner's decision of
 * 2026-12-26; kit-research `react2shell-llm-key-theft-vs-kit`).
 *
 * An npm project with a high or critical advisory failed the check. The same advisory in a pnpm, Yarn
 * or Bun project was a warning from osv-scanner, or nothing without it. The project's own package
 * manager now answers, through the runner `kit advisories` uses, with npm's rule: high or critical
 * fails, and a time-limited exception in `audit-exceptions.json` covers the advisory it names.
 *
 * An audit that could not run is not a finding: the row says why and points at osv-scanner, as it did
 * before. One that ran in part still fails on what it found.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import {
  detectAuditRunner,
  runAudit,
  type Advisory,
  type AuditOutcome,
} from "./advisory-baseline.js";
import { AUDIT_EXCEPTIONS_FILE, endOfDay, parseAuditExceptions } from "./audit-exceptions.js";
import type { SecurityCheckResult } from "./security-types.js";

const SHOWN = 5;

/** The advisory ids an exception covers today. */
async function excepted(root: string, now: Date): Promise<Set<string>> {
  try {
    const raw: unknown = JSON.parse(await readFile(join(root, AUDIT_EXCEPTIONS_FILE), "utf8"));
    const live = parseAuditExceptions(raw, now).exceptions.filter(
      (e) => endOfDay(e.expires) >= now.getTime(),
    );
    return new Set(live.map((e) => e.advisory.toLowerCase()));
  } catch {
    return new Set();
  }
}

/** The row for one audit. Pure. */
export function managerAuditRow(
  outcome: AuditOutcome,
  covered: ReadonlySet<string> = new Set(),
): SecurityCheckResult {
  const base = { category: "dependency" as const, name: `${outcome.manager} audit` };
  const serious = outcome.advisories.filter(
    (a) => a.severity === "high" || a.severity === "critical",
  );
  const open = serious.filter((a) => !covered.has(a.id.toLowerCase()));
  if (open.length > 0) {
    const critical = open.filter((a) => a.severity === "critical").length;
    const partly = outcome.error ? `; the audit did not finish: ${outcome.error}` : "";
    return {
      ...base,
      status: "fail",
      severity: critical > 0 ? "critical" : "high",
      detail: `${critical} critical, ${open.length - critical} high advisories: ${named(open)}${partly}`,
      suggestion: `update the packages named; with no fixed version, add a time-limited exception to ${AUDIT_EXCEPTIONS_FILE}`,
    };
  }
  if (outcome.error) {
    const detail = `${base.name} could not run (${outcome.error}); see the osv-scanner (deps) row`;
    return { ...base, status: "skip", detail, didNotRun: true };
  }
  const note = serious.length > 0 ? `; ${serious.length} covered by a time-limited exception` : "";
  return { ...base, status: "pass", detail: `no high or critical advisories${note}` };
}

function named(advisories: Advisory[]): string {
  const list = advisories.slice(0, SHOWN).map((a) => `${a.package} (${a.id})`);
  const more = advisories.length - list.length;
  return more > 0 ? `${list.join(", ")}, +${more} more` : list.join(", ");
}

/** The row for a project whose lockfile is pnpm's, Yarn's or Bun's; null for any other project. */
export async function checkManagerAudit(
  root: string,
  timeoutMs: number,
): Promise<SecurityCheckResult | null> {
  const runner = await detectAuditRunner(root);
  if (!runner || runner.manager === "npm") return null;
  return managerAuditRow(runAudit(root, runner, timeoutMs), await excepted(root, new Date()));
}
