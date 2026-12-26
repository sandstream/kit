/**
 * The first release an OSV advisory names as fixed, read one way for every caller: the install-time
 * cooling waiver (`triage-cooling.ts`), the advisory lines of `kit triage gem|cargo|go`
 * (`triage-registry.ts`) and the scanner-pin waiver (`scanner-pin-waiver.ts`).
 *
 * Two things the reading must get right, because OSV files ecosystems differently:
 *
 *   - SEMVER and ECOSYSTEM ranges both count. npm, crates.io and Go use SEMVER; PyPI and RubyGems use
 *     ECOSYSTEM. A GIT range names commits, not releases, and is not read.
 *   - A PyPI name is compared as PEP 503 normalises it (case, and runs of `-`, `_`, `.`), because the
 *     advisory may spell it differently from the requested one. Every other ecosystem compares exactly.
 *
 * Only a plain `x.y.z` counts as a version; an advisory whose fixes are all spelled otherwise names
 * none, and the waiver that reads it stays held. Nothing here imports from the repo, so the modules
 * above can all import it without a cycle.
 */

export type Triple = [number, number, number];

/** A vulnerability record as far as the waivers read it. */
export interface OsvVuln {
  id: string;
  affected?: {
    package?: { name?: string };
    ranges?: { type?: string; events?: Record<string, string>[] }[];
  }[];
}

/**
 * The records in one OSV `/v1/query` answer, or null when the answer does not say. OSV splits a long
 * answer and names the rest with `next_page_token`: part of a list is not the list, so that is null
 * too, unless the part already names a malicious package, which no later page can take back.
 */
export function osvRecords(answer: unknown): OsvVuln[] | null {
  if (!answer || typeof answer !== "object") return null;
  const { vulns, next_page_token: more } = answer as { vulns?: unknown; next_page_token?: unknown };
  const records = (Array.isArray(vulns) ? (vulns as OsvVuln[]) : []).filter(
    (v) => typeof v?.id === "string",
  );
  if (!more) return records;
  const malicious = records.filter((v) => v.id.startsWith("MAL-"));
  return malicious.length > 0 ? malicious : null;
}

/** A package as OSV files it. `ecosystem` is OSV's name for it ("PyPI", "npm", "Go", …). */
export interface OsvPackageName {
  ecosystem?: string;
  name: string;
}

const STABLE = /^(\d+)\.(\d+)\.(\d+)$/;

/** A plain `x.y.z` as numbers, or null for anything else (a pre-release, a date, a commit). */
export function triple(version: string): Triple | null {
  const m = STABLE.exec(version);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

export function compareTriple(a: Triple, b: Triple): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

/** True when the advisory's package name is `pkg`, by the rule of `pkg`'s ecosystem. */
export function sameOsvName(pkg: OsvPackageName, name: unknown): boolean {
  if (typeof name !== "string") return false;
  if (pkg.ecosystem !== "PyPI") return name === pkg.name;
  const norm = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");
  return norm(name) === norm(pkg.name);
}

/** The smallest fixed version above `current` in one range's events that cover `current`. */
function fixedIn(events: Record<string, string>[], current: Triple): Triple | null {
  let introduced: Triple = [0, 0, 0];
  let best: Triple | null = null;
  for (const event of events) {
    if (event.introduced !== undefined) introduced = triple(event.introduced) ?? [0, 0, 0];
    const fixed = event.fixed === undefined ? null : triple(event.fixed);
    if (!fixed || compareTriple(introduced, current) > 0 || compareTriple(fixed, current) <= 0) {
      continue;
    }
    if (!best || compareTriple(fixed, best) < 0) best = fixed;
  }
  return best;
}

/** The smallest fixed version above `current` that the advisory names for this package. */
export function firstFixedAbove(
  vuln: OsvVuln,
  pkg: OsvPackageName,
  current: Triple,
): Triple | null {
  const ranges = (vuln.affected ?? [])
    .filter((affected) => sameOsvName(pkg, affected.package?.name))
    .flatMap((affected) => affected.ranges ?? [])
    .filter((range) => range.type === "SEMVER" || range.type === "ECOSYSTEM");
  let best: Triple | null = null;
  for (const range of ranges) {
    const fixed = fixedIn(range.events ?? [], current);
    if (fixed && (!best || compareTriple(fixed, best) < 0)) best = fixed;
  }
  return best;
}
