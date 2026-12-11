/**
 * Nesting depth and cognitive complexity per body: the ratchet behind two `kit standards` rows.
 *
 * Only the TypeScript engine (`kit-js-ccn/v1`) measures them
 * (src/standards-javascript-worker-cognitive.ts); a Lizard-only scan has no such rows. Each over-limit
 * body is frozen in `.kit-baseline.json` as `<complexity key>|nesting=<n>` under
 * `standards.nesting_metrics`, and `|cognitive=<n>` under `standards.cognitive_metrics`. A frozen
 * body may fall but not rise; an unfrozen body over the limit is a new finding.
 */
import type { ComplexityFinding } from "./standards-general-scan.js";

export type StructureMetric = "nesting" | "cognitive";

/** Whether the scan measured this metric at all (the TypeScript engine ran on some source). */
export function measuresStructure(findings: ComplexityFinding[]): boolean {
  return findings.some((f) => typeof f.nesting === "number" && typeof f.cognitive === "number");
}

/** Bodies whose value for `metric` exceeds `limit`. */
export function overStructureLimit(
  findings: ComplexityFinding[],
  metric: StructureMetric,
  limit: number,
): ComplexityFinding[] {
  return findings.filter((f) => (f[metric] ?? 0) > limit);
}

/** `<identity>|<metric>=<value>` for one body. */
export function structureMetricKey(
  identity: string,
  metric: StructureMetric,
  value: number,
): string {
  return `${identity}|${metric}=${value}`;
}

/** Frozen value per identity; the highest wins if an identity is listed twice. */
export function frozenStructure(entries: string[], metric: StructureMetric): Map<string, number> {
  const frozen = new Map<string, number>();
  const suffix = new RegExp(`^(.*)\\|${metric}=(\\d+)$`);
  for (const entry of entries) {
    const match = suffix.exec(entry);
    if (!match) continue;
    frozen.set(match[1]!, Math.max(frozen.get(match[1]!) ?? 0, Number(match[2])));
  }
  return frozen;
}

/** Over-limit bodies that are new or above their frozen value. */
export function freshStructure(
  over: ComplexityFinding[],
  metric: StructureMetric,
  frozen: Map<string, number>,
  identity: (f: ComplexityFinding) => string,
): ComplexityFinding[] {
  return over.filter((f) => {
    const value = frozen.get(identity(f));
    return value === undefined || (f[metric] ?? 0) > value;
  });
}
