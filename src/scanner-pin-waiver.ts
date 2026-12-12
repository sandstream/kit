/**
 * A security-fix waiver for the scanner-pin cooling rule (`src/scanner-pin-cooling.test.ts`).
 *
 * A scanner pin may not move to a version younger than the cooling period. A scanner's own security
 * fix must not wait 14 days for that, and must not be bypassed by hand either. So a pin inside the
 * cooling period passes only with a committed waiver in `contracts/upstream-pin-published.json`,
 * keyed like its publish time (`<row id>@<pinned>`):
 *
 *   "waivers": { "scanner/trivy@0.77.1": {
 *     "fixes": ["GHSA-…"], "previous": "0.76.2", "source": "OSV", "checked": "<iso>" } }
 *
 * `scripts/upstream-watch.mjs --record-pins` writes it, and only from what OSV says, by the rules
 * `kit triage`'s install-time waiver applies (`triage-cooling.ts`):
 *
 *   - OSV lists the advisory against the previous pin and not against the new one. A release that
 *     calls itself a fix is not one; nothing but the advisory source can create a waiver.
 *   - The new pin is the FIRST published release at or above each advisory's fixed version. A newer
 *     release is not waived, so an old advisory cannot carry a brand new release through.
 *   - A failed or malformed OSV answer creates nothing (fail closed): the pin stays held.
 *
 * The test reads the waiver offline (`waiverProblem`): it checks the record is well formed, names
 * advisory ids in a known format, a previous version older than the pin, and a check made after the
 * pin was published and not in the future. It cannot re-ask OSV, so what it holds is that the record
 * exists in the diff, where a reviewer sees it, and that only the script's derivation writes one.
 *
 * Which OSV package a row is: a PyPI or npm row's own package; a GitHub-release row only when the
 * contract names its Go module in `osv` (`github.com/<repo>` or `github.com/<repo>/vN`).
 */
import { ageDays, triple, type OsvVuln } from "./triage-cooling.js";
import type { WatchEntry } from "./upstream-watch.js";

type Triple = NonNullable<ReturnType<typeof triple>>;

/** A contract row, with the Go module OSV files a GitHub-release scanner under. */
export type WaivableEntry = WatchEntry & { osv?: { ecosystem: "Go"; package: string } };

export interface PinWaiver {
  fixes: string[];
  previous: string;
  source: "OSV";
  checked: string;
}

export interface OsvPackage {
  ecosystem: "PyPI" | "npm" | "Go";
  name: string;
}

/** OSV records for one version of a package, or null when OSV could not be asked or answered. */
export type OsvQuery = (pkg: OsvPackage, version: string) => Promise<OsvVuln[] | null>;

/** A JSON POST that resolves to null on any failure. */
export type PostJson = (url: string, body: unknown) => Promise<unknown>;

/** GitHub (GHSA), CVE, PyPI (PYSEC) and Go (GO) advisory ids. */
export const ADVISORY_ID =
  /^(?:GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,7}|PYSEC-\d{4}-\d{1,7}|GO-\d{4}-\d{4,7})$/;
const MAX_FIXES = 20;
const OSV_QUERY = "https://api.osv.dev/v1/query";

function cmp(a: Triple, b: Triple): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

/** The OSV package a contract row is filed under, or null when none is known. */
export function osvPackage(entry: WaivableEntry): OsvPackage | null {
  const { source } = entry;
  if (source.kind === "pypi") return { ecosystem: "PyPI", name: source.package };
  if (source.kind === "npm") return { ecosystem: "npm", name: source.package };
  if (source.kind !== "github-release" || entry.osv?.ecosystem !== "Go") return null;
  const name = entry.osv.package;
  const root = `github.com/${source.repo}`;
  return name === root || new RegExp(`^${literal(root)}/v\\d+$`).test(name)
    ? { ecosystem: "Go", name }
    : null;
}

function literal(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function sameName(pkg: OsvPackage, name: unknown): boolean {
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
    if (!fixed || cmp(introduced, current) > 0 || cmp(fixed, current) <= 0) continue;
    if (!best || cmp(fixed, best) < 0) best = fixed;
  }
  return best;
}

/**
 * The smallest fixed version above `current` named by the advisory for this package. SEMVER and
 * ECOSYSTEM ranges both count (OSV files PyPI under ECOSYSTEM); a fixed version that is not a plain
 * `x.y.z` is not read, so an advisory with only such fixes names none.
 */
export function firstFixedAbove(vuln: OsvVuln, pkg: OsvPackage, current: Triple): Triple | null {
  const ranges = (vuln.affected ?? [])
    .filter((affected) => sameName(pkg, affected.package?.name))
    .flatMap((affected) => affected.ranges ?? [])
    .filter((range) => range.type === "SEMVER" || range.type === "ECOSYSTEM");
  let best: Triple | null = null;
  for (const range of ranges) {
    const fixed = fixedIn(range.events ?? [], current);
    if (fixed && (!best || cmp(fixed, best) < 0)) best = fixed;
  }
  return best;
}

/** The lowest published `x.y.z` at or above `floor`. */
function firstPublishedFrom(versions: string[], floor: Triple): string | null {
  const at = versions
    .map((v) => ({ v, t: triple(v) }))
    .filter((x): x is { v: string; t: Triple } => x.t !== null && cmp(x.t, floor) >= 0)
    .sort((a, b) => cmp(a.t, b.t));
  return at[0]?.v ?? null;
}

export interface WaiverInput {
  entry: WaivableEntry;
  /** The version pinned before this bump. */
  previous: string;
  /** Every version the feed lists (`observed.published`'s keys). */
  versions: string[];
  query: OsvQuery;
  now: number;
}

export type Derivation = { waiver: PinWaiver } | { none: string };

/** The advisories OSV lists against `previous` and no longer against the pin, or why there are none. */
async function fixedAdvisories(
  input: WaiverInput,
  pkg: OsvPackage,
): Promise<{ none: string } | { gone: OsvVuln[] }> {
  const pinned = input.entry.pinned ?? "";
  const [before, after] = [await input.query(pkg, input.previous), await input.query(pkg, pinned)];
  if (!before || !after) return { none: "OSV could not be asked; no waiver" };
  const gone = before.filter((v) => !after.some((a) => a.id === v.id));
  if (gone.length === 0) {
    return { none: `OSV lists no advisory against ${input.previous} that ${pinned} fixes` };
  }
  return { gone };
}

/** A waiver for a pin inside its cooling period, derived from OSV alone, or why there is none. */
export async function deriveWaiver(input: WaiverInput): Promise<Derivation> {
  const { entry, previous } = input;
  const pkg = osvPackage(entry);
  if (!pkg) return { none: `no OSV package is known for ${entry.id} (add "osv" to its row)` };
  const [from, to] = [triple(previous), triple(entry.pinned ?? "")];
  if (!from || !to || cmp(to, from) <= 0) {
    return { none: `${entry.pinned} is not a release after ${previous}` };
  }
  const found = await fixedAdvisories(input, pkg);
  if ("none" in found) return found;
  for (const vuln of found.gone) {
    const id = String(vuln.id);
    if (!ADVISORY_ID.test(id))
      return { none: `OSV id ${id.slice(0, 40)} is not in a known format` };
    const fixed = firstFixedAbove(vuln, pkg, from);
    if (!fixed) return { none: `${id} names no fixed version` };
    const first = firstPublishedFrom(input.versions, fixed);
    if (first !== entry.pinned) return { none: `the first release that fixes ${id} is ${first}` };
  }
  const fixes = found.gone.map((v) => v.id).sort();
  const checked = new Date(input.now).toISOString();
  return { waiver: { fixes, previous, source: "OSV", checked } };
}

/** What is wrong with a waiver's advisory ids, or null. */
function fixesProblem(fixes: unknown): string | null {
  const ids = Array.isArray(fixes) ? (fixes as unknown[]) : [];
  if (ids.length === 0 || ids.length > MAX_FIXES) return "a waiver names 1 to 20 advisories";
  const known = ids.every((id) => typeof id === "string" && ADVISORY_ID.test(id));
  return known ? null : "a waiver's fixes must be GHSA, CVE, PYSEC or GO advisory ids";
}

/** What is wrong with a waiver's check time: it must follow the pin's release and not be in the future. */
function checkedProblem(checked: unknown, publishedAt: string | undefined, now: number) {
  const at = typeof checked === "string" ? Date.parse(checked) : Number.NaN;
  const published = publishedAt ? Date.parse(publishedAt) : Number.NaN;
  if (at >= published && at <= now) return null;
  return "a waiver must be checked after the pin was published, and not in the future";
}

/** What is wrong with a committed waiver for a row's pin, or null when it holds. Offline. */
export function waiverProblem(
  entry: WaivableEntry,
  waiver: unknown,
  publishedAt: string | undefined,
  now: number,
): string | null {
  if (!waiver || typeof waiver !== "object") return "the waiver is not an object";
  const w = waiver as Partial<Record<keyof PinWaiver, unknown>>;
  if (w.source !== "OSV") return "a waiver's source must be OSV";
  if (!osvPackage(entry)) return `no OSV package is known for ${entry.id}`;
  const [from, to] = [triple(String(w.previous)), triple(entry.pinned ?? "")];
  const older = from && to && cmp(from, to) < 0;
  if (!older) return "a waiver's previous must be older than the pin";
  return fixesProblem(w.fixes) ?? checkedProblem(w.checked, publishedAt, now);
}

/** An OSV lookup over a JSON POST; anything but `{ vulns?: [...] }` is a failed lookup (null). */
export function osvQuery(postJson: PostJson): OsvQuery {
  return async (pkg, version) => {
    const body = { package: { name: pkg.name, ecosystem: pkg.ecosystem }, version };
    const answer = (await postJson(OSV_QUERY, body)) as { vulns?: unknown } | null;
    if (!answer || typeof answer !== "object") return null;
    if (answer.vulns === undefined) return [];
    if (!Array.isArray(answer.vulns)) return null;
    return (answer.vulns as OsvVuln[]).filter((v) => typeof v?.id === "string");
  };
}

/** The version a row pinned before, from the publish-time record as it stood before this run. */
export function previousPin(
  id: string,
  pinned: string,
  published: Record<string, string>,
  waivers: Record<string, PinWaiver>,
): string | undefined {
  const held = waivers[`${id}@${pinned}`]?.previous;
  if (held) return held;
  const prefix = `${id}@`;
  const old = Object.keys(published)
    .filter((k) => k.startsWith(prefix) && k !== `${id}@${pinned}`)
    .map((k) => k.slice(prefix.length));
  return old.length === 1 ? old[0] : undefined;
}

export interface RecordInput {
  entries: WaivableEntry[];
  /** The publish-time record as it stood before this run: it names the previous pin. */
  before: { published: Record<string, string>; waivers: Record<string, PinWaiver> };
  /** The publish times this run records, keyed `<id>@<pinned>`. */
  published: Record<string, string>;
  /** The versions a row's feed lists, or none when the lookup failed. */
  versions: (id: string) => string[];
  limit: number;
  now: number;
  query: OsvQuery;
}

/**
 * The waivers for every pin inside its cooling period that OSV shows to be a first fix, and one
 * line for each such pin that gets none. A pin outside the period needs none and gets none.
 */
export async function recordWaivers(input: RecordInput) {
  const waivers: Record<string, PinWaiver> = {};
  const notes: string[] = [];
  for (const entry of input.entries) {
    const key = `${entry.id}@${entry.pinned}`;
    const age = ageDays(input.published[key], input.now);
    if (!entry.pinned || age === undefined || age >= input.limit) continue;
    const { published, waivers: held } = input.before;
    const previous = previousPin(entry.id, entry.pinned, published, held);
    if (!previous) {
      notes.push(`${key}: inside the cooling period, and no previous pin is recorded; no waiver`);
      continue;
    }
    const versions = input.versions(entry.id);
    const result = await deriveWaiver({ ...input, entry, previous, versions });
    if ("waiver" in result) waivers[key] = result.waiver;
    else notes.push(`${key}: inside the cooling period, no waiver: ${result.none}`);
  }
  return { waivers, notes };
}
