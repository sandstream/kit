/**
 * Fix-age enrichment for `kit security advisories`.
 *
 * Reports how many days an advisory's fix has been available (from OSV `published` / `fixed`
 * metadata), so teams can tell a 2-day-old advisory from a 180-day-old neglected fix.
 * Best-effort and fail-open: offline / air-gap / test runs gracefully display `-`.
 */
import { isAirGap } from "./scanners.js";
import { isTestRun } from "./audit.js";

const OSV_VULN_BASE = "https://api.osv.dev/v1/vulns/";
const ADVISORY_ID_RE = /^(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,19})$/i;
const MAX_LOOKUPS = 25;
const DEFAULT_TIMEOUT_MS = 3_000;
const MS_PER_DAY = 86_400_000;

export interface AdvisoryFixAge {
  hasFix: boolean;
  published?: string;
  days?: number;
  label: string;
}

/** Format an ISO-8601 date string as whole days since `published`, or `-` if unparseable. */
export function formatFixAgeDays(isoDate: string | undefined, nowMs = Date.now()): string {
  if (!isoDate) return "-";
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return "-";
  const days = Math.max(0, Math.floor((nowMs - ts) / MS_PER_DAY));
  return `${days}d`;
}

function hasFixedEvent(doc: Record<string, unknown>): boolean {
  const affected = Array.isArray(doc.affected) ? doc.affected : [];
  for (const item of affected) {
    const rec = (item ?? {}) as Record<string, unknown>;
    const ranges = Array.isArray(rec.ranges) ? rec.ranges : [];
    for (const r of ranges) {
      const events = Array.isArray((r as Record<string, unknown>)?.events)
        ? ((r as Record<string, unknown>).events as unknown[])
        : [];
      if (events.some((e) => typeof (e as Record<string, unknown>)?.fixed === "string")) {
        return true;
      }
    }
  }
  return false;
}

/** Pure parser: extract fix availability and age in days from an OSV `/v1/vulns/<id>` payload. */
export function extractFixAgeFromOsv(doc: unknown, nowMs = Date.now()): AdvisoryFixAge {
  if (!doc || typeof doc !== "object") return { hasFix: false, label: "-" };
  const rec = doc as Record<string, unknown>;
  const published =
    typeof rec.published === "string"
      ? rec.published
      : typeof rec.modified === "string"
        ? rec.modified
        : undefined;
  const hasFix = hasFixedEvent(rec);
  if (!hasFix) return { hasFix: false, published, label: "no-fix" };
  const label = formatFixAgeDays(published, nowMs);
  const ts = published ? Date.parse(published) : Number.NaN;
  const days = Number.isFinite(ts) ? Math.max(0, Math.floor((nowMs - ts) / MS_PER_DAY)) : undefined;
  return { hasFix: true, published, days, label };
}

export interface LookupFixAgeOptions {
  fetchFn?: (url: string, init?: RequestInit) => Promise<{ ok: boolean; json(): Promise<unknown> }>;
  nowMs?: number;
  timeoutMs?: number;
  airGap?: boolean;
}

async function fetchOneFixAge(
  id: string,
  fetchFn: NonNullable<LookupFixAgeOptions["fetchFn"]>,
  nowMs: number,
  timeoutMs: number,
): Promise<[string, string]> {
  try {
    const res = await fetchFn(`${OSV_VULN_BASE}${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return [id, "-"];
    const info = extractFixAgeFromOsv(await res.json(), nowMs);
    return [id, info.label];
  } catch {
    return [id, "-"];
  }
}

/** Best-effort lookup of fix-age labels (`14d`, `no-fix`, `-`) for GHSA/CVE advisory ids. */
export async function lookupAdvisoryFixAges(
  ids: readonly string[],
  opts: LookupFixAgeOptions = {},
): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const skipNet =
    !opts.fetchFn &&
    (opts.airGap === true || isAirGap() || process.env.KIT_ADVISORIES === "0" || isTestRun());
  if (skipNet) return out;
  const unique = [...new Set(ids.filter((id) => ADVISORY_ID_RE.test(id)))].slice(0, MAX_LOOKUPS);
  if (unique.length === 0) return out;
  const fetchFn = opts.fetchFn ?? fetch;
  const nowMs = opts.nowMs ?? Date.now();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const entries = await Promise.all(
    unique.map((id) => fetchOneFixAge(id, fetchFn, nowMs, timeoutMs)),
  );
  for (const [id, label] of entries) out.set(id, label);
  return out;
}

/** Format one advisory line with a fixed-width `fix-age` column (`fix:14d` / `fix:no-fix` / `fix:-`). */
export function formatAdvisoryWithFixAge(
  a: { severity: string; package: string; id: string; title: string },
  fixAge?: string,
): string {
  const ageCol = `fix:${fixAge ?? "-"}`.padEnd(10);
  return `${a.severity.padEnd(9)} ${ageCol} ${a.package}  ${a.id}  ${a.title.slice(0, 60)}`;
}
