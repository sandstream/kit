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

/** The smaller of two fixed versions, either of which may be absent. */
function lowest(a: Triple | null, b: Triple | null): Triple | null {
  if (!a || !b) return a ?? b;
  return cmp(a, b) <= 0 ? a : b;
}

/** Whether `from`..this event (`fixed`, exclusive, or `last_affected`, inclusive) covers `v`. */
function closedHit(from: Triple, event: Record<string, unknown>, v: Triple): Hit {
  const inclusive = event.fixed === undefined;
  const end = versionTriple(inclusive ? event.last_affected : event.fixed);
  const affected = cmp(from, v) <= 0 && (end === null || below(v, end, inclusive));
  return { affected, fixed: affected && end && !inclusive ? end : null };
}

/** One range's events against the version, OSV's order: introduced, then fixed or last_affected. */
function rangeHit(range: Range, v: Triple, openEnd: ReturnType<typeof lastKnown>): Hit {
  const events = Array.isArray(range.events) ? (range.events as Record<string, unknown>[]) : [];
  const hit: Hit = { affected: false, fixed: null };
  let from: Triple | null = null;
  for (const event of events.filter((e) => typeof e === "object" && e !== null)) {
    if (event.introduced !== undefined) {
      from = versionTriple(event.introduced) ?? [0, 0, 0];
    } else if (from !== null) {
      const closed = closedHit(from, event, v);
      hit.affected ||= closed.affected;
      hit.fixed = lowest(hit.fixed, closed.fixed);
      from = null;
    }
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

/** One affected entry against the version: its `versions` list and its readable ranges. */
function entryHit(entry: Affected, v: Triple, version: string): Hit {
  const hit: Hit = { affected: listed(entry.versions, version), fixed: null };
  const openEnd = lastKnown(entry.database_specific?.last_known_affected_version_range);
  const ranges = Array.isArray(entry.ranges) ? (entry.ranges as Range[]) : [];
  for (const range of ranges.filter((r) => r?.type === "ECOSYSTEM" || r?.type === "SEMVER")) {
    const one = rangeHit(range, v, openEnd);
    hit.affected ||= one.affected;
    hit.fixed = lowest(hit.fixed, one.fixed);
  }
  return hit;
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
    const hit = entryHit(entry, v, version);
    affected ||= hit.affected;
    fixed = lowest(fixed, hit.fixed);
  }
  return { affected, fixed: affected && fixed ? show(fixed) : null };
}
