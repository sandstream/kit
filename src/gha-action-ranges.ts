/**
 * Whether an OSV "GitHub Actions" record covers one version of an action, and the first fixed
 * version above it. Pure.
 *
 * OSV orders no versions for this ecosystem: a `version` query for tj-actions/changed-files 45.0.7
 * returns nothing although GHSA-mrrh-fwg8-r2c3 covers `introduced 0, fixed 46.0.1` (measured
 * 2026-12-13). So the ranges are read here. GitHub's converter writes two shapes kit must read:
 *   - `ECOSYSTEM` ranges whose versions are plain numbers (`46.0.1`, `41`), read as x.y.z with
 *     missing parts as 0;
 *   - a range left open (an `introduced` with no `fixed`) whose upper bound sits only in
 *     `database_specific.last_known_affected_version_range` (`< 3.0.0`, `<= 45.0.7`). Read
 *     literally, it would mark every later release as affected.
 * A version kit cannot read fails closed: an unreadable `introduced` counts as 0, an unreadable
 * upper bound as no bound, so the record covers the version rather than clearing it.
 */

/** One OSV record, as far as this reads it. */
export interface ActionVuln {
  id?: unknown;
  summary?: unknown;
  aliases?: unknown;
  database_specific?: { severity?: unknown } | null;
  affected?: unknown;
}

interface Affected {
  package?: { name?: unknown; ecosystem?: unknown };
  versions?: unknown;
  ranges?: unknown;
  database_specific?: { last_known_affected_version_range?: unknown } | null;
}

interface Range {
  type?: unknown;
  events?: unknown;
}

type Triple = [number, number, number];

/** `v4.1.2`, `4.1.2`, `41`, `3.28` as a triple; anything else is null. */
export function versionTriple(text: unknown): Triple | null {
  if (typeof text !== "string") return null;
  const m = /^v?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?$/.exec(text.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}

function cmp(a: Triple, b: Triple): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

const show = (t: Triple): string => t.join(".");

/** The open range's end from `< X` / `<= X`, or null when there is none to read. */
function lastKnown(raw: unknown): { at: Triple; inclusive: boolean } | null {
  if (typeof raw !== "string") return null;
  const m = /^\s*(<=?)\s*(\S+)\s*$/.exec(raw);
  const at = m ? versionTriple(m[2]) : null;
  return m && at ? { at, inclusive: m[1] === "<=" } : null;
}

interface Hit {
  affected: boolean;
  fixed: Triple | null;
}

function below(v: Triple, end: Triple, inclusive: boolean): boolean {
  const c = cmp(v, end);
  return inclusive ? c <= 0 : c < 0;
}

/** One range's events against the version, OSV's order: introduced, then fixed or last_affected. */
function rangeHit(range: Range, v: Triple, openEnd: ReturnType<typeof lastKnown>): Hit {
  const events = Array.isArray(range.events) ? (range.events as Record<string, unknown>[]) : [];
  const hit: Hit = { affected: false, fixed: null };
  let from: Triple | null = null;
  for (const event of events) {
    if (event?.introduced !== undefined) {
      from = versionTriple(event.introduced) ?? [0, 0, 0];
      continue;
    }
    if (from === null) continue;
    const end = versionTriple(event?.fixed ?? event?.last_affected);
    const inclusive = event?.fixed === undefined;
    if (cmp(from, v) <= 0 && (end === null || below(v, end, inclusive))) {
      hit.affected = true;
      if (end && !inclusive) hit.fixed = end;
    }
    from = null;
  }
  if (from !== null && cmp(from, v) <= 0) {
    hit.affected ||= openEnd === null || below(v, openEnd.at, openEnd.inclusive);
  }
  return hit;
}

/** An exact entry in the record's `versions` list (`1` there is the moving tag v1, not 1.0.0). */
function listed(versions: unknown, version: string): boolean {
  const bare = (x: string): string => x.trim().replace(/^v/, "");
  return (
    Array.isArray(versions) &&
    versions.some((x) => typeof x === "string" && bare(x) === bare(version))
  );
}

function entriesFor(vuln: ActionVuln, names: ReadonlySet<string>): Affected[] {
  const all = Array.isArray(vuln.affected) ? (vuln.affected as Affected[]) : [];
  return all.filter((a) => {
    const name = a?.package?.name;
    return (
      a?.package?.ecosystem === "GitHub Actions" &&
      typeof name === "string" &&
      names.has(name.toLowerCase())
    );
  });
}

/**
 * Whether the record covers `version` of an action filed under any of `names` (lower case), and
 * the smallest fixed version above it among the ranges that cover it.
 */
export function actionVersionHit(
  vuln: ActionVuln,
  names: ReadonlySet<string>,
  version: string,
): { affected: boolean; fixed: string | null } {
  const v = versionTriple(version);
  if (!v) return { affected: false, fixed: null };
  let affected = false;
  let fixed: Triple | null = null;
  for (const entry of entriesFor(vuln, names)) {
    affected ||= listed(entry.versions, version);
    const openEnd = lastKnown(entry.database_specific?.last_known_affected_version_range);
    const ranges = Array.isArray(entry.ranges) ? (entry.ranges as Range[]) : [];
    for (const range of ranges.filter((r) => r?.type === "ECOSYSTEM" || r?.type === "SEMVER")) {
      const hit = rangeHit(range, v, openEnd);
      affected ||= hit.affected;
      if (hit.fixed && (!fixed || cmp(hit.fixed, fixed) < 0)) fixed = hit.fixed;
    }
  }
  return { affected, fixed: affected && fixed ? show(fixed) : null };
}
