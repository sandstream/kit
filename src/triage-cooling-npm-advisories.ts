/**
 * The npm advisory DB as a second source for the cooling waiver (`triage-cooling.ts`).
 *
 * `npm audit` reads the GitHub Advisory Database through the registry's bulk endpoint; the waiver
 * read only OSV. When OSV had not ingested an npm record yet (GHSA-w3gc-668g-rf8f, cross-spawn
 * `>=7.0.0 <7.1.1`, 2026-12-04: OSV had only a CVE alias with git ranges), the cooling period held
 * the fix that kit's own `npm audit` gate demanded. The endpoint lives on the npm registry kit
 * already reads, so no new host is contacted.
 *
 * The rule is the OSV one: an advisory that affects the version in use and not the candidate waives
 * the hold only when the candidate is the lowest published stable release it does not affect. A range
 * this module cannot read, an unreadable answer or a failed request never waives (fail closed).
 */

/** One advisory as the bulk endpoint lists it: an id and its `vulnerable_versions` range. */
interface NpmAdvisory {
  id: string;
  /** The `vulnerable_versions` range, or null when the answer carried none. */
  vulnerable: string | null;
}

/** The advisories for some versions of a package, or null when the registry could not be read. */
export type NpmAdvisoryLookup = (pkg: string, versions: string[]) => Promise<NpmAdvisory[] | null>;

/** What one source says about the waiver: waived, refused (`block`), or nothing to waive. */
export type WaiverVerdict = { waived: string; source: string } | { note?: string; block?: true };

type Triple = [number, number, number];

const GHSA = /GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}/;
const COMPARATOR = /^(<=|>=|<|>|=)?v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$/;
const STABLE = /^(\d+)\.(\d+)\.(\d+)$/;
const SOURCE = "npm advisory DB";

function triple(version: string): Triple | null {
  const m = STABLE.exec(version);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function compare(a: Triple, b: Triple): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

/** Whether a stable version meets one comparator, or null when the comparator is not one kit reads. */
function meets(token: string, v: Triple): boolean | null {
  const m = COMPARATOR.exec(token);
  if (!m) return null;
  const c = compare(v, [Number(m[2]), Number(m[3]), Number(m[4])]);
  const op = m[1] ?? "=";
  // A stable version is below X.Y.Z-pre exactly when it is below X.Y.Z, and never equal to it.
  if (m[5]) return op === "=" ? false : op.startsWith("<") ? c < 0 : c >= 0;
  if (op === "<") return c < 0;
  if (op === "<=") return c <= 0;
  if (op === ">") return c > 0;
  if (op === ">=") return c >= 0;
  return c === 0;
}

/** Whether a range (`>=7.0.0 <7.1.1 || <6.0.6`) covers a stable version; null when it cannot be read. */
export function rangeCovers(range: string | null, v: Triple): boolean | null {
  if (typeof range !== "string" || range.trim() === "") return null;
  let covered = false;
  for (const set of range.split("||")) {
    const tokens = set
      .replace(/(<=|>=|<|>|=)\s+/g, "$1")
      .trim()
      .split(/\s+/);
    if (tokens.length === 1 && tokens[0] === "*") return true;
    let all = true;
    for (const token of tokens) {
      const hit = meets(token, v);
      if (hit === null) return null;
      all &&= hit;
    }
    covered ||= all;
  }
  return covered;
}

/** The id to print: the GHSA id from the advisory URL, else the registry's numeric id. */
function advisoryId(entry: { id?: unknown; url?: unknown }): string {
  const ghsa = typeof entry.url === "string" ? GHSA.exec(entry.url)?.[0] : undefined;
  return ghsa ?? `npm-advisory-${Number(entry.id) || "unknown"}`;
}

/** The registry's bulk advisory lookup at `base` (the npm registry or its named mirror). */
export function npmAdvisoryLookup(
  postJson: (url: string, body: unknown) => Promise<unknown>,
  base: string,
): NpmAdvisoryLookup {
  const url = `${base.replace(/\/+$/, "")}/-/npm/v1/security/advisories/bulk`;
  return async (pkg, versions) => {
    // An injected or failing transport that throws reads as no answer: the waiver then fails closed.
    const answer = await postJson(url, { [pkg]: versions }).catch(() => null);
    if (!answer || typeof answer !== "object" || Array.isArray(answer)) return null;
    const listed = (answer as Record<string, unknown>)[pkg];
    if (listed === undefined) return [];
    if (!Array.isArray(listed)) return null;
    return listed
      .filter((e): e is Record<string, unknown> => !!e && typeof e === "object")
      .map((e) => ({
        id: advisoryId(e),
        vulnerable: typeof e.vulnerable_versions === "string" ? e.vulnerable_versions : null,
      }));
  };
}

/** The lowest published stable version above `current` that the range does not cover. */
function firstUnaffected(published: string[], current: Triple, range: string): string | null {
  let best: { v: string; t: Triple } | null = null;
  for (const v of published) {
    const t = triple(v);
    if (!t || compare(t, current) <= 0 || (best && compare(t, best.t) >= 0)) continue;
    if (rangeCovers(range, t) === false) best = { v, t };
  }
  return best?.v ?? null;
}

interface NpmWaiverInput {
  pkg: string;
  current: string;
  candidate: string;
  published: string[];
}

/** The waiver verdict from the npm advisory DB, by the same rule as the OSV one. */
export async function npmAdvisoryWaiver(
  lookup: NpmAdvisoryLookup,
  input: NpmWaiverInput,
): Promise<WaiverVerdict> {
  const cur = triple(input.current);
  const cand = triple(input.candidate);
  if (!cur || !cand) return {};
  const advisories = await lookup(input.pkg, [input.current, input.candidate]);
  if (!advisories) return { note: `the ${SOURCE} could not be read` };
  const fixed: string[] = [];
  for (const adv of advisories) {
    const [before, after] = [rangeCovers(adv.vulnerable, cur), rangeCovers(adv.vulnerable, cand)];
    if (before === null || after === null) {
      return { note: `${adv.id} has a range kit cannot read`, block: true };
    }
    if (!before || after) continue;
    const first = firstUnaffected(input.published, cur, adv.vulnerable ?? "");
    if (first !== input.candidate) {
      const name = `${input.pkg}@${first}`.replace(/[^\x20-\x7e]/g, "?").slice(0, 80);
      return { note: `the first release that fixes ${adv.id} is ${name}`, block: true };
    }
    fixed.push(adv.id);
  }
  return fixed.length > 0 ? { waived: fixed.join(", "), source: SOURCE } : {};
}
