/**
 * `kit triage review`: join each triage PASS in `.kit-triage.jsonl` to what is known about that
 * release today, so kit can count its own false passes (kit-research
 * `anchor-closed-learning-loop-vs-kit`).
 *
 * Every row lands in one class:
 *  - `false-pass`   dated evidence (a `MAL-` record, an unpublish) came after the PASS;
 *  - `missed-known` the evidence was dated before the PASS: a triage bug, named with the kit
 *                   version that wrote the receipt, when the receipt records one;
 *  - `withdrawn-date-unknown`  a deprecation, yank or removal whose source gives no date, so
 *                   kit cannot say whether it came before or after the PASS;
 *  - `clean`        every probe ran and found nothing;
 *  - `unverifiable` a probe could not run, the row names no exact release, or the line is
 *                   damaged. Never counted as clean.
 *
 * An undated withdrawal is not guessed into `false-pass`: it has its own class, `--enforce` fails
 * on it, and it is left out of the false-pass rate (numerator and the verifiable denominator that
 * counts toward the floor). One date is measured: npm's `time.modified`. A document modified at or
 * before the PASS means the withdrawal was already there, so the row is `missed-known`.
 *
 * TORN LINES. `check-security.ts` skips a damaged line, because there it only weakens a freshness
 * question. `decision-ledger.ts` reports one, because that ledger is the review surface. This
 * command is a review surface too, so a damaged line is reported as an `unverifiable` row with its
 * line number, never dropped; it does not by itself fail the run, because the ledger is
 * append-only evidence and one torn append loses one record, not the file.
 */
import type { AirGapView } from "./triage-cooling.js";
import { probe, rowIdentity, type Evidence, type ReviewDeps } from "./triage-review-evidence.js";
import { plain } from "./triage-registry.js";

/**
 * Below this many verifiable rows the report prints counts, not a false-pass rate. A handful of
 * rows is not a rate (the research note's sample-size caveat); 30 is the conventional floor
 * below which a proportion's interval is too wide to quote.
 */
export const FALSE_PASS_RATE_MIN_ROWS = 30;

export type ReviewClass =
  "false-pass" | "missed-known" | "withdrawn-date-unknown" | "clean" | "unverifiable";
const REVIEW_CLASSES: readonly ReviewClass[] = [
  "false-pass",
  "missed-known",
  "withdrawn-date-unknown",
  "clean",
  "unverifiable",
];

export interface ReviewRow {
  line: number;
  class: ReviewClass;
  timestamp: string | null;
  type: string | null;
  target: string | null;
  version?: string;
  evidence: Evidence[];
  /** Why the row is unverifiable. */
  reason?: string;
  /** For a missed-known row: the kit version that wrote the receipt, or why it is not known. */
  knew?: string;
}

export interface ReviewReport {
  rows: ReviewRow[];
  counts: Record<ReviewClass, number>;
  verifiable: number;
  /** false-pass / verifiable, or null below `FALSE_PASS_RATE_MIN_ROWS`. */
  rate: number | null;
}

interface LedgerRow {
  line: number;
  timestamp: string;
  passAt: number;
  type: string;
  target: string;
  triagedSpec?: string;
  version?: string;
  kitVersion?: string;
}

type Parsed = LedgerRow | { line: number; reason: string; raw?: Record<string, unknown> };

const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

function parseLine(text: string, line: number): Parsed {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { line, reason: `line ${line} is damaged: not JSON (a torn append?)` };
  }
  const o = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const [timestamp, type, target] = [str(o.timestamp), str(o.type), str(o.target)];
  if (!timestamp || !type || !target) {
    return { line, raw: o, reason: `line ${line} is damaged: no timestamp, type or target` };
  }
  const passAt = Date.parse(timestamp);
  if (Number.isNaN(passAt)) return { line, raw: o, reason: `line ${line}: unreadable timestamp` };
  return {
    line,
    timestamp,
    passAt,
    type,
    target,
    triagedSpec: str(o.triagedSpec),
    version: str(o.version),
    kitVersion: str(o.kitVersion),
  };
}

/** Every non-blank line of the ledger, parsed or with the reason it could not be. */
function parseLedger(text: string): Parsed[] {
  const out: Parsed[] = [];
  text.split("\n").forEach((l, i) => {
    if (l.trim()) out.push(parseLine(l.replace(/\r$/, ""), i + 1));
  });
  return out;
}

const UNKNOWN_KIT = "kit version unknown (receipt predates the field)";

/** The class of a passed row, from what the probes found. */
export function classify(
  row: Pick<LedgerRow, "passAt" | "kitVersion">,
  evidence: Evidence[],
  gaps: string[],
): Pick<ReviewRow, "class" | "reason" | "knew"> {
  if (evidence.length > 0) {
    const known = (e: Evidence) => e.date ?? e.noLaterThan;
    const before = evidence.some(
      (e) => known(e) !== undefined && Date.parse(known(e)!) <= row.passAt,
    );
    if (!before) {
      const dated = evidence.some((e) => e.date !== null);
      return { class: dated ? "false-pass" : "withdrawn-date-unknown" };
    }
    return { class: "missed-known", knew: row.kitVersion ? `kit ${row.kitVersion}` : UNKNOWN_KIT };
  }
  if (gaps.length > 0) return { class: "unverifiable", reason: gaps.join("; ") };
  return { class: "clean" };
}

async function reviewRow(row: LedgerRow, deps: ReviewDeps, air: AirGapView): Promise<ReviewRow> {
  const base = { line: row.line, timestamp: row.timestamp, type: row.type, target: row.target };
  const id = rowIdentity(row);
  if (typeof id === "string") return { ...base, class: "unverifiable", evidence: [], reason: id };
  const found = await probe(id, deps, air);
  return {
    ...base,
    version: id.version,
    evidence: found.evidence,
    ...classify(row, found.evidence, found.gaps),
  };
}

function damagedRow(p: Exclude<Parsed, LedgerRow>): ReviewRow {
  return {
    line: p.line,
    class: "unverifiable",
    timestamp: str(p.raw?.timestamp) ?? null,
    type: str(p.raw?.type) ?? null,
    target: str(p.raw?.target) ?? null,
    evidence: [],
    reason: p.reason,
  };
}

/** Same URL, same answer: one request per document for the whole run. */
function memoised(deps: ReviewDeps): ReviewDeps {
  const gets = new Map<string, ReturnType<ReviewDeps["getDoc"]>>();
  const posts = new Map<string, Promise<unknown>>();
  return {
    ...deps,
    getDoc: (url) => {
      if (!gets.has(url)) gets.set(url, deps.getDoc(url));
      return gets.get(url)!;
    },
    postJson: (url, body) => {
      const key = `${url}\n${JSON.stringify(body)}`;
      if (!posts.has(key)) posts.set(key, deps.postJson(url, body));
      return posts.get(key)!;
    },
  };
}

function summarise(rows: ReviewRow[]): ReviewReport {
  const counts = Object.fromEntries(REVIEW_CLASSES.map((c) => [c, 0])) as Record<
    ReviewClass,
    number
  >;
  for (const r of rows) counts[r.class]++;
  // withdrawn-date-unknown is left out of both sides: its date cannot be placed against the PASS.
  const verifiable = counts["false-pass"] + counts["missed-known"] + counts.clean;
  const rate = verifiable >= FALSE_PASS_RATE_MIN_ROWS ? counts["false-pass"] / verifiable : null;
  return { rows, counts, verifiable, rate };
}

/**
 * Review every PASS row (at or after `since`, when given) against today's evidence. A damaged
 * line is always kept, since its date cannot be read.
 */
export async function reviewLedger(
  text: string,
  deps: ReviewDeps,
  air: AirGapView,
  since?: number,
): Promise<ReviewReport> {
  const cached = memoised(deps);
  const parsed = parseLedger(text).filter(
    (p) => since === undefined || !("passAt" in p) || p.passAt >= since,
  );
  const rows: ReviewRow[] = [];
  const POOL = 8;
  for (let i = 0; i < parsed.length; i += POOL) {
    const batch = parsed.slice(i, i + POOL);
    rows.push(
      ...(await Promise.all(
        batch.map((p) => ("passAt" in p ? reviewRow(p, cached, air) : damagedRow(p))),
      )),
    );
  }
  return summarise(rows);
}

/** Which receipt types are re-queried, and how. Printed under every text report. */
const COVERAGE = [
  "re-queried: npm (registry: unpublished, removed, deprecated; OSV MAL-),",
  "  pip (PyPI: removed, yanked; OSV MAL-), release on GitHub (release deleted, asset removed)",
  "reported unverifiable: skill, repo, docker, brew, all, a release outside GitHub,",
  "  and any npm or pip row whose receipt names no exact version",
];

function label(r: ReviewRow): string {
  const what = [r.type, r.target]
    .filter(Boolean)
    .map((v) => plain(v!))
    .join(" ");
  const version = r.version && !r.target?.includes(r.version) ? ` (${plain(r.version)})` : "";
  return `line ${r.line}  ${what || "?"}${version}`;
}

function evidenceLine(e: Evidence): string {
  if (e.date) return `      ${e.detail}  dated ${e.date}`;
  const bound = e.noLaterThan ? `; no later than ${e.noLaterThan} (registry modified time)` : "";
  return `      ${e.detail}  date not published by the source${bound}`;
}

/** The classes `--enforce` fails on. */
export const FLAGGED: readonly ReviewClass[] = [
  "false-pass",
  "missed-known",
  "withdrawn-date-unknown",
];

function flaggedLines(rows: ReviewRow[]): string[] {
  const flagged = rows.filter((r) => FLAGGED.includes(r.class));
  if (flagged.length === 0) return [];
  const lines = ["", "Flagged:"];
  for (const r of flagged) {
    lines.push(`  ${r.class.toUpperCase()}  ${label(r)}`, `      passed ${r.timestamp}`);
    lines.push(...r.evidence.map(evidenceLine));
    if (r.knew) lines.push(`      receipt written by: ${r.knew}`);
  }
  return lines;
}

/** The text report. */
export function renderReview(report: ReviewReport, ledger: string): string[] {
  const { counts, verifiable, rate } = report;
  const lines = [
    `kit triage review: ${ledger}, ${report.rows.length} PASS row(s)`,
    ...REVIEW_CLASSES.map((c) => `  ${c.padEnd(22)} ${counts[c]}`),
    rate === null
      ? `false-pass rate: not given; ${verifiable} verifiable row(s) is too small a sample (the floor is ${FALSE_PASS_RATE_MIN_ROWS})`
      : `false-pass rate: ${(rate * 100).toFixed(1)}% (${counts["false-pass"]} of ${verifiable} verifiable rows)`,
    `  (${counts["withdrawn-date-unknown"]} withdrawn-date-unknown row(s) not counted in the rate or toward the floor)`,
    ...flaggedLines(report.rows),
  ];
  const unverifiable = report.rows.filter((r) => r.class === "unverifiable");
  if (unverifiable.length > 0) lines.push("", "Unverifiable (never counted as clean):");
  for (const r of unverifiable) lines.push(`  ${label(r)}: ${r.reason}`);
  lines.push("", "Coverage:", ...COVERAGE.map((l) => `  ${l}`));
  return lines;
}
