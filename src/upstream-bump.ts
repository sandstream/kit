/**
 * Scanner bumps the weekly upstream watch applies itself (`scripts/upstream-watch.mjs --apply`).
 *
 * A row of `contracts/upstream-watch.json` that pins a scanner names the newest version outside the
 * cooling period (`cooled`, by `kit triage`'s rule). When that version is newer than the pin, the bump
 * is mechanical: the same version string moves in `.kit.toml`, `mise.toml`, the workflows' `pip`
 * installs, the contract's `pinned` and the prose that names the pinned version, and the publish time
 * the feed reported is recorded, so `src/scanner-pin-cooling.test.ts` passes on the result.
 *
 * Everything here is pure: file texts in, file texts out. A bump that cannot be done blind is not
 * half-applied; it is skipped with the reason, and the report names it for a person:
 *
 *   - a row in `NOT_AUTOMATIC` (an archive checksum, vendored rule data, a re-measurement);
 *   - a new major version (for 0.x, a new minor), whose behaviour change needs a person;
 *   - a version whose publish time the feed did not give, or gave inside the cooling period: a
 *     recorded time is the feed's own (`published_at` of a GitHub release, the npm `time`, the first
 *     PyPI upload), never a tag or commit date and never an estimate;
 *   - a rewrite after which any pin site of the tool disagrees with the new pin, or none moved.
 *
 * The pin-site readers are the ones `src/scanner-pin-cooling.test.ts` cross-checks with, so a bump
 * this module accepts is one that test accepts.
 */
import { ageDays, triple } from "./triage-cooling.js";
import type { Source, WatchEntry, WatchResult } from "./upstream-watch.js";

export interface PinSite {
  file: string;
  tool: string;
  version: string;
}

/** `"aqua:owner/tool" = "1.2.3"` lines of a mise `[tools]` table (`.kit.toml`, `mise.toml`). */
export function tomlPins(file: string, text: string): PinSite[] {
  const line = /^"[a-z]+:(?:[^"/]+\/)?([^"/]+)"\s*=\s*"([^"]+)"/gm;
  return [...text.matchAll(line)].map((m) => ({ file, tool: m[1], version: m[2] }));
}

/** `pip install x==1.2.3` / `pipx install x==1.2.3`, and the `version:` of a trivy-action step. */
export function workflowPins(file: string, text: string): PinSite[] {
  const pins = [...text.matchAll(/\bpipx? install (?:--user )?([A-Za-z0-9._-]+)==(\S+)/g)].map(
    (m) => ({ file, tool: m[1], version: m[2] }),
  );
  for (const step of text.split(/\n\s*- (?=name:|uses:)/)) {
    if (!/uses: aquasecurity\/trivy-action@/.test(step)) continue;
    const version = /\n\s+version: v?(\S+)/.exec(step)?.[1];
    pins.push({ file, tool: "trivy", version: version ?? "(unpinned)" });
  }
  return pins;
}

/**
 * Rule data vendored from a scanner's release (`src/gitleaks-rules.json`): the header's
 * `source.version` is the pin, and its tool is the file's name (`scanner/gitleaks-rules`).
 */
export function dataFilePins(file: string, text: string): PinSite[] {
  const tool = /([^/\\]+)\.json$/.exec(file)?.[1] ?? file;
  let version = "(unreadable)";
  try {
    const source = (JSON.parse(text) as { source?: { version?: unknown } }).source;
    if (typeof source?.version === "string") version = source.version;
  } catch {
    // An unreadable header is reported as a mismatch, never skipped.
  }
  return [{ file, tool, version }];
}

/** Pinned tools that are not scanners kit delegates to, and why each is not watched. */
const NOT_SCANNERS: ReadonlyMap<string, string> = new Map([
  ["typescript", "the compiler kit builds with; package-lock.json pins it"],
  ["pipx", "the installer CI uses for the Python scanners"],
]);

/** Every disagreement between a pin site and the contract, as one line each. */
export function pinMismatches(sites: PinSite[], entries: WatchEntry[]): string[] {
  const problems: string[] = [];
  for (const site of sites) {
    if (NOT_SCANNERS.has(site.tool)) continue;
    const row = entries.find((e) => e.id === `scanner/${site.tool}`);
    if (row?.pinned !== site.version) {
      const want = row ? `the contract pins ${row.pinned ?? "nothing"}` : "no contract row";
      problems.push(`${site.file} pins ${site.tool} ${site.version}, ${want}`);
    }
  }
  return problems;
}

/** Rows whose bump needs a step this module cannot do blind, and the step. */
export const NOT_AUTOMATIC: ReadonlyMap<string, string> = new Map([
  [
    "scanner/trivy",
    ".github/workflows/triage-deps.yml pins the release archive's SHA-256 (TRIVY_SHA256): read the new checksum from the release and check it, then bump by hand",
  ],
  [
    "scanner/gitleaks-rules",
    "vendored rule data: regenerate src/gitleaks-rules.json with scripts/gitleaks-rules.mjs and pass src/gitleaks-rules-corpus.test.ts",
  ],
  [
    "scanner/bumblebee",
    "src/bumblebee.ts pins a SHA-256 per platform tarball next to BUMBLEBEE_VERSION",
  ],
  [
    "scanner/lizard",
    ".kit.toml asks for a re-measurement before the next lizard bump (two releases misplaced function ends; owner decision, issue #716)",
  ],
]);

/** Files whose prose names a pinned version as `<Tool> <version>`; the rewrite keeps them current. */
export const PROSE_FILES: readonly string[] = [
  "README.md",
  "SECURITY-SCANNING.md",
  "docs/SEMGREP-GATE.md",
];

/** The mise tool tables the rewrite edits. */
export const TOML_FILES: readonly string[] = [".kit.toml", "mise.toml"];

const FEED_NAMES: Partial<Record<Source["kind"], string>> = {
  npm: "npm",
  pypi: "PyPI",
  "github-release": "GitHub release",
};

export interface Bump {
  id: string;
  tool: string;
  from: string;
  to: string;
  /** The feed's own publish time of `to`. */
  publishedAt: string;
  feed: string;
  /** The advisories an OSV waiver lets it move for, inside the cooling period. */
  fixes?: string[];
}

export interface Skip {
  id: string;
  reason: string;
}

/** a > b for two stable `x.y.z` versions; anything else is not comparable and is not newer. */
function isNewer(a: string, b: string): boolean {
  const x = triple(a);
  const y = triple(b);
  if (!x || !y) return false;
  return x[0] - y[0] > 0 || (x[0] === y[0] && (x[1] - y[1] > 0 || (x[1] === y[1] && x[2] > y[2])));
}

/** A major step; for 0.x the minor is the breaking one. */
function isMajorStep(from: string, to: string): boolean {
  const x = triple(from);
  const y = triple(to);
  if (!x || !y) return true;
  return x[0] !== y[0] || (x[0] === 0 && x[1] !== y[1]);
}

/** Why a move needs a person whatever the version's age, or null when it does not. */
export function personReason(id: string, from: string, to: string): string | null {
  const blocked = NOT_AUTOMATIC.get(id);
  if (blocked) return `${from} → ${to} needs a person: ${blocked}`;
  return isMajorStep(from, to) ? `${from} → ${to} is a major step and needs a person` : null;
}

/** Why a newer cooled version cannot move blind, or null when it can. */
function holdReason(
  id: string,
  move: { from: string; to: string; publishedAt: string | undefined },
  limit: number,
  now: number,
): string | null {
  const { from, to, publishedAt } = move;
  const person = personReason(id, from, to);
  if (person) return person;
  const age = ageDays(publishedAt, now);
  if (age === undefined || age < limit) {
    return `${from} → ${to}: the feed gave no publish time outside the cooling period`;
  }
  return null;
}

/** The version a scanner row pins, without a leading `v`; null for any other row. */
export function scannerPin(entry: WatchEntry): string | null {
  const from = entry.pinned?.replace(/^v/, "");
  return entry.id.startsWith("scanner/") && from && from !== "latest" ? from : null;
}

export function toBump(entry: WatchEntry, from: string, to: string, publishedAt: string): Bump {
  const tool = entry.id.slice("scanner/".length);
  const feed = FEED_NAMES[entry.source.kind] ?? entry.source.kind;
  return { id: entry.id, tool, from, to, publishedAt, feed };
}

/** The bump one row asks for, a reason it is skipped, or null when there is nothing to move. */
function planOne(
  entry: WatchEntry,
  result: WatchResult | undefined,
  limit: number,
  now: number,
): Bump | Skip | null {
  const from = scannerPin(entry);
  if (!from) return null;
  if (!result || result.state === "lookup-failed") {
    return { id: entry.id, reason: `lookup failed: ${result?.detail ?? "no result"}` };
  }
  const to = result.cooled?.version;
  if (!to || !isNewer(to, from)) return null;
  const publishedAt = result.observed?.published?.[to];
  const reason = holdReason(entry.id, { from, to, publishedAt }, limit, now);
  if (reason || !publishedAt) return { id: entry.id, reason: reason ?? "no publish time" };
  return toBump(entry, from, to, publishedAt);
}

/** Which scanner rows move this run, and which newer cooled versions wait for a person and why. */
export function planBumps(
  entries: WatchEntry[],
  results: WatchResult[],
  limit: number,
  now: number,
): { bumps: Bump[]; skipped: Skip[] } {
  const bumps: Bump[] = [];
  const skipped: Skip[] = [];
  for (const entry of entries) {
    const planned = planOne(
      entry,
      results.find((r) => r.id === entry.id),
      limit,
      now,
    );
    if (planned && "to" in planned) bumps.push(planned);
    else if (planned) skipped.push(planned);
  }
  return { bumps, skipped };
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Text after the version that would make it part of a longer version (`1.2.3` in `1.2.30`). */
const VERSION_END = "(?![0-9A-Za-z_-]|\\.[0-9A-Za-z])";

/** One file's text with `tool`'s pin moved from `from` to `to`, by the file's kind. */
export function rewriteText(file: string, text: string, bump: Bump): string {
  const tool = escape(bump.tool);
  const from = escape(bump.from);
  let pattern: RegExp | null = null;
  if (TOML_FILES.includes(file)) {
    pattern = new RegExp(`^("[a-z]+:(?:[^"/]+\\/)?${tool}"\\s*=\\s*")${from}(")`, "gm");
  } else if (file.startsWith(".github/workflows/")) {
    pattern = new RegExp(`(\\bpipx? install (?:--user )?${tool}==)${from}${VERSION_END}()`, "g");
  } else if (PROSE_FILES.includes(file)) {
    pattern = new RegExp(`(\\b${tool}\\s+v?)${from}${VERSION_END}()`, "gi");
  }
  return pattern ? text.replace(pattern, `$1${bump.to}$2`) : text;
}

/** Every pin site of the files the cooling test reads, except the vendored data files. */
function sitesOf(files: Record<string, string>): PinSite[] {
  return Object.entries(files).flatMap(([file, text]) => {
    if (TOML_FILES.includes(file)) return tomlPins(file, text);
    if (file.startsWith(".github/workflows/")) return workflowPins(file, text);
    return [];
  });
}

/**
 * Apply one bump to `files` (repository-relative POSIX path → text) and to the contract rows.
 * Returns the changed texts, or an error and nothing changed when a pin site of the tool would
 * disagree with the new pin afterwards, or no pin site moved.
 */
export function applyBump(
  files: Record<string, string>,
  entries: WatchEntry[],
  bump: Bump,
): { files: Record<string, string>; entries: WatchEntry[]; changed: string[] } | { error: string } {
  const out: Record<string, string> = {};
  const changed: string[] = [];
  for (const [file, text] of Object.entries(files)) {
    out[file] = rewriteText(file, text, bump);
    if (out[file] !== text) changed.push(file);
  }
  const moved = entries.map((e) => (e.id === bump.id ? { ...e, pinned: bump.to } : e));
  const sites = sitesOf(out).filter((s) => s.tool === bump.tool);
  if (!sitesOf(files).some((s) => s.tool === bump.tool && s.version === bump.from)) {
    return { error: `${bump.id}: no pin site of ${bump.tool} ${bump.from} found` };
  }
  const wrong = pinMismatches(sites, moved);
  if (wrong.length) return { error: `${bump.id}: ${wrong.join("; ")}` };
  return { files: out, entries: moved, changed };
}

/**
 * Publish times of the versions pinned now, keyed `<id>@<pinned>`; old pins drop out. A failed
 * lookup, or a feed that does not list the pinned version, keeps a recorded value. A `github-file`
 * row's pin is a blob, which has no publish time.
 */
export function pinTimes(
  entries: WatchEntry[],
  observedTime: (entry: WatchEntry) => string | undefined,
  recorded: Record<string, string>,
): { published: Record<string, string>; missing: string[] } {
  const published: Record<string, string> = {};
  const missing: string[] = [];
  for (const entry of entries) {
    if (!entry.pinned || entry.pinned === "latest" || entry.source.kind === "github-file") continue;
    const key = `${entry.id}@${entry.pinned}`;
    const at = observedTime(entry) ?? recorded[key];
    if (at) published[key] = at;
    else missing.push(key);
  }
  const sorted = Object.entries(published).sort(([a], [b]) => a.localeCompare(b));
  return { published: Object.fromEntries(sorted), missing };
}

/** What a waived bump says after its publish time; nothing for an ordinary one. */
const waivedNote = (b: Bump) =>
  b.fixes ? `; first fix of ${b.fixes.join(", ")}, let through by an OSV waiver` : "";

/** The changelog fragment of one run: one line per bump, old → new, with the recorded time. */
export function renderFragment(bumps: Bump[], limit: number, date: string): string {
  const lines = bumps.map(
    (b) =>
      `  - ${b.tool} ${b.from} → ${b.to} (${b.feed}, published ${b.publishedAt}${waivedNote(b)})`,
  );
  return [
    "### Changed",
    "",
    `- **Scanner pins moved to the newest releases outside the ${limit}-day cooling period** by the`,
    `  upstream watch on ${date} (\`node scripts/upstream-watch.mjs --apply\`); each publish`,
    "  time is the feed's own, recorded in `contracts/upstream-pin-published.json`:",
    ...lines,
    "",
  ].join("\n");
}

/** The pull request's text: what moved, what waits for a person, and how the branch behaves. */
export function renderSummary(bumps: Bump[], skipped: Skip[], limit: number, date: string): string {
  const moved = bumps.map(
    (b) => `| \`${b.id}\` | ${b.from} | ${b.to} | ${b.publishedAt} (${b.feed})${waivedNote(b)} |`,
  );
  const waiting = skipped.map((s) => `- \`${s.id}\`: ${s.reason}`);
  return [
    `Scanner bumps applied by the upstream watch on ${date}: each pin moves to the newest release`,
    `outside the ${limit}-day cooling period, or, where the row says so, to the first release that fixes`,
    "an advisory OSV lists against the version pinned now.",
    "",
    "| scanner | pinned | moves to | published |",
    "|---|---|---|---|",
    ...moved,
    "",
    ...(waiting.length ? ["Not applied, a person bumps these:", "", ...waiting, ""] : []),
    "The workflow rebuilds this branch from `main` when it runs and updates this pull request; do not",
    "push to it. Nothing merges it automatically: the owner merges after CI is green.",
    "",
  ].join("\n");
}
