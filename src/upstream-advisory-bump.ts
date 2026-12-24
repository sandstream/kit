/**
 * The daily half of the upstream watch: does OSV list an advisory against a scanner version kit pins
 * now, and may its first fix move in before the cooling period ends?
 *
 * The weekly run moves a pin to the newest cooled release, so a vulnerable scanner could wait a week
 * for a run and then two more for the cooling period. This asks OSV about every pin each day. The
 * version it proposes is the FIRST published release that fixes an advisory, and only when
 * `deriveWaiver` (`scanner-pin-waiver.ts`) accepts it: the same rule that writes the waiver
 * `src/scanner-pin-cooling.test.ts` asks for, so there is one definition of "a fix need not wait".
 * When the first fix is already cooled, the ordinary bump covers it and nothing here is waived.
 *
 * Pure, with the OSV lookup injected. A row OSV could not answer for, or has no known package for, is
 * reported as not checked; it is never reported as clean.
 */
import { compareTriple, firstFixedAbove, triple, type OsvVuln } from "./osv-first-fixed.js";
import {
  ADVISORY_ID,
  deriveWaiver,
  firstPublishedFrom,
  osvPackage,
  type OsvPackage,
  type OsvQuery,
  type WaivableEntry,
} from "./scanner-pin-waiver.js";
import { ageDays } from "./triage-cooling.js";
import { type Bump, personReason, scannerPin, type Skip, toBump } from "./upstream-bump.js";
import type { WatchResult } from "./upstream-watch.js";

export interface AdvisoryRow {
  id: string;
  pinned: string;
  advisories: string[];
  /** What happens to the pin, in one sentence. */
  outcome: string;
}

export interface AdvisoryPlan {
  /** Pins with an advisory OSV lists today. */
  rows: AdvisoryRow[];
  /** First fixes inside the cooling period that a waiver lets through. */
  bumps: Bump[];
  /** Pins OSV was not able to answer for, and why. */
  unchecked: Skip[];
}

export interface AdvisoryInput {
  entries: WaivableEntry[];
  results: WatchResult[];
  limit: number;
  now: number;
  query: OsvQuery;
}

/** The lowest published release that fixes at least one of the advisories. */
function firstFix(
  vulns: OsvVuln[],
  pkg: OsvPackage,
  from: string,
  versions: string[],
): string | null {
  const current = triple(from);
  if (!current) return null;
  const releases = vulns
    .map((vuln) => firstFixedAbove(vuln, pkg, current))
    .map((fixed) => fixed && triple(firstPublishedFrom(versions, fixed) ?? ""))
    .filter((t) => t !== null)
    .sort(compareTriple);
  return releases[0]?.join(".") ?? null;
}

/** The waived bump for one vulnerable pin, or the sentence that says why there is none. */
async function fixFor(
  input: AdvisoryInput,
  entry: WaivableEntry,
  from: string,
  first: string | null,
): Promise<Bump | string> {
  const published = input.results.find((r) => r.id === entry.id)?.observed?.published ?? {};
  if (Object.keys(published).length === 0) return "the release feed could not be read";
  if (!first) return "no release in the feed is known to fix it";
  const person = personReason(entry.id, from, first);
  if (person) return person;
  const age = ageDays(published[first], input.now);
  if (age === undefined) return `${first} fixes it, but the feed gave no publish time`;
  if (age >= input.limit) return `${first} fixes it and is outside the cooling period`;
  const derived = await deriveWaiver({
    entry: { ...entry, pinned: first },
    ...{ previous: from, versions: Object.keys(published), query: input.query, now: input.now },
  });
  if ("none" in derived) return `${first} is held by the cooling period: ${derived.none}`;
  return { ...toBump(entry, from, first, published[first]), fixes: derived.waiver.fixes };
}

/** What to do about the advisories OSV lists against one pin. */
async function planRow(
  input: AdvisoryInput,
  entry: WaivableEntry,
  asked: { from: string; pkg: OsvPackage; vulns: OsvVuln[] },
): Promise<{ row: AdvisoryRow; bump?: Bump }> {
  const { from, pkg, vulns } = asked;
  const published = input.results.find((r) => r.id === entry.id)?.observed?.published ?? {};
  const first = firstFix(vulns, pkg, from, Object.keys(published));
  const fix = await fixFor(input, entry, from, first);
  // An id in no known format is not repeated into an issue or a pull request.
  const advisories = vulns.map((v) => (ADVISORY_ID.test(v.id) ? v.id : "(unrecognised id)"));
  const row = { id: entry.id, pinned: from, advisories };
  if (typeof fix === "string") return { row: { ...row, outcome: fix } };
  const outcome = `${fix.to} is the first fix; the bot proposes it now`;
  return { row: { ...row, outcome }, bump: fix };
}

/** Ask OSV about every scanner pin, and plan the first fixes that need not wait. */
export async function planAdvisoryBumps(input: AdvisoryInput): Promise<AdvisoryPlan> {
  const plan: AdvisoryPlan = { rows: [], bumps: [], unchecked: [] };
  for (const entry of input.entries) {
    const from = scannerPin(entry);
    if (!from) continue;
    const pkg = osvPackage(entry);
    const vulns = pkg && (await input.query(pkg, from));
    if (!pkg || !vulns) {
      const reason = pkg ? "OSV could not be asked" : "no OSV package is known for it";
      plan.unchecked.push({ id: entry.id, reason });
    } else if (vulns.length > 0) {
      const { row, bump } = await planRow(input, entry, { from, pkg, vulns });
      plan.rows.push(row);
      if (bump) plan.bumps.push(bump);
    }
  }
  return plan;
}

/** The weekly plan with each waived first fix in place of that row's ordinary bump or skip. */
export function withAdvisoryBumps(
  planned: { bumps: Bump[]; skipped: Skip[] },
  urgent: Bump[],
): { bumps: Bump[]; skipped: Skip[] } {
  const ids = new Set(urgent.map((b) => b.id));
  return {
    bumps: [...urgent, ...planned.bumps.filter((b) => !ids.has(b.id))],
    skipped: planned.skipped.filter((s) => !ids.has(s.id)),
  };
}

/** The report's section on the pins themselves; always present, so silence is never "clean". */
export function renderAdvisories(plan: AdvisoryPlan): string {
  const rows = plan.rows.map(
    (r) => `| \`${r.id}\` | ${r.pinned} | ${r.advisories.join(", ")} | ${r.outcome} |`,
  );
  const table = ["| scanner | pinned | advisories | fix |", "|---|---|---|---|", ...rows];
  return [
    "## Advisories against the pinned scanners",
    "",
    ...(rows.length ? table : ["OSV lists no advisory against the pins it was asked about."]),
    "",
    ...(plan.unchecked.length ? ["Not checked:", ""] : []),
    ...plan.unchecked.map((u) => `- \`${u.id}\`: ${u.reason}`),
    "",
  ].join("\n");
}
