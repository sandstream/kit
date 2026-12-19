/**
 * When the bumblebee catalog-age warning may not fail a gate that makes warnings fatal.
 *
 * Two kit rules can contradict each other. `src/bumblebee-age.ts` warns once the pinned catalogs
 * are older than `WARN_AFTER_DAYS`, and `KIT_BUMBLEBEE_REQUIRED=1` (the security and publish
 * workflows) turns that warning into a failure. The scanner-pin cooling rule
 * (`src/scanner-pin-cooling.test.ts`) forbids moving the pin to a release younger than the cooling
 * period. While every newer release is still cooling, nothing can satisfy both, and every pull
 * request goes red for a fix no one is allowed to make.
 *
 * So the age warning is held, not failed, exactly while the cooling rule blocks the only way out:
 *
 *   - at least one stable release newer than the pin exists, and
 *   - every stable release newer than the pin was published less than the cooling period ago.
 *
 * Once the oldest of those has cooled, the hold ends and the warning fails again. A hold therefore
 * never outlasts one cooling period. It only ever covers the age warning: an unscanned tree or a
 * finding is never held. Anything not decidable (no release list, an unparsable tag or date, a date
 * in the future, a cooling period of 0) is no hold: the gate fails closed as before.
 */
import { isNewer } from "./update-check.js";

export interface StableRelease {
  version: string;
  publishedAt: string;
}

export type CoolingHold =
  { held: true; versions: string[]; endsAt: string } | { held: false; reason: string };

const DAY_MS = 24 * 60 * 60 * 1000;

function bareVersion(tag: unknown): string | null {
  if (typeof tag !== "string") return null;
  const bare = tag.trim().replace(/^v/i, "");
  return /^\d+\.\d+\.\d+$/.test(bare) ? bare : null;
}

/** The stable releases of a GitHub releases payload, or null when any entry cannot be read. */
export function stableReleases(payload: unknown): StableRelease[] | null {
  if (!Array.isArray(payload)) return null;
  const out: StableRelease[] = [];
  for (const raw of payload as Record<string, unknown>[]) {
    if (!raw || typeof raw !== "object") return null;
    if (raw.draft === true || raw.prerelease === true) continue;
    const version = bareVersion(raw.tag_name);
    const publishedAt = raw.published_at;
    if (!version || typeof publishedAt !== "string" || Number.isNaN(Date.parse(publishedAt))) {
      return null;
    }
    out.push({ version, publishedAt });
  }
  return out;
}

/** Whether the catalog-age warning for `pinned` is held by the cooling period at `now`. */
export function coolingHold(
  pinned: string,
  releases: StableRelease[] | null,
  coolingDays: number,
  now: number,
): CoolingHold {
  if (coolingDays <= 0) return { held: false, reason: "the cooling period is off" };
  if (!releases) return { held: false, reason: "the release list could not be read" };
  const newer = releases.filter((r) => isNewer(r.version, pinned));
  if (newer.length === 0) return { held: false, reason: `no release newer than ${pinned}` };
  const times = newer.map((r) => Date.parse(r.publishedAt));
  if (times.some((t) => t > now)) return { held: false, reason: "a release date is in the future" };
  const cooled = newer.filter((_, i) => now - times[i] >= coolingDays * DAY_MS);
  if (cooled.length > 0) {
    return { held: false, reason: `${cooled[0].version} is outside the cooling period` };
  }
  const endsAt = new Date(Math.min(...times) + coolingDays * DAY_MS).toISOString();
  return { held: true, versions: newer.map((r) => r.version), endsAt };
}

/** True for the one row a hold may cover: the bumblebee catalog-age warning of a clean scan. */
export function isStaleCatalogWarning(row: { status?: string; evidenceStatus?: string }): boolean {
  return row.status === "warn" && row.evidenceStatus === "stale";
}
