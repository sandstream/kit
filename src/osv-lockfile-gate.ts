/**
 * The nightly OSV gate for kit's own npm lockfiles (`scripts/osv-lockfile-gate.mjs`).
 *
 * `npm audit` reads the npm advisory database only. OSV also holds the `MAL-` records of the
 * OpenSSF malicious-packages feed, which npm audit never reports. This gate asks OSV through the
 * lookup `kit check` already uses for the dependency surface (`loadAdvisories`), reads each record
 * it names, and fails on a HIGH or CRITICAL advisory or on any `MAL-` record.
 *
 * A record with no severity is rated high: an unrated hole is not a safe one (the rule
 * `osv-summary.ts` applies to osv-scanner output). A lockfile that cannot be read, a lookup that
 * cannot finish and a record that cannot be fetched each fail the gate; none of them reads as clean.
 * A GHSA advisory can be excused by `audit-exceptions.json`, the same file and rules as the npm
 * audit gate, matched by the record's id or one of its aliases. A `MAL-` record never can.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseAuditExceptions, endOfDay, type AuditException } from "./audit-exceptions.js";
import { graphFromNpmLock, type NpmLock } from "./dependency-surface.js";
import {
  defaultAdvisoryDeps,
  loadAdvisories,
  type AdvisoryDeps,
  type PackageRef,
} from "./dependency-surface-advisories.js";

export type OsvLevel = "critical" | "high" | "medium" | "low";

export interface RatedRecord {
  id: string;
  aliases: string[];
  level: OsvLevel;
  /** False when the record gave no severity and `level` is the fail-closed `high`. */
  rated: boolean;
  withdrawn: boolean;
}

export interface LockfileFinding {
  lockfile: string;
  pkg: string;
  record: RatedRecord;
}

export interface GateDeps {
  /** A file's text, or null when it does not exist or cannot be read. */
  readText: (path: string) => string | null;
  /** Names in a directory, or [] when it does not exist. */
  listDir: (path: string) => string[];
  advisories: AdvisoryDeps;
  /** GET a JSON document, or throw. */
  getJson: (url: string) => Promise<unknown>;
  now: () => Date;
}

export interface GateResult {
  code: 0 | 1;
  lines: string[];
}

const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";
const LABELS: Record<string, OsvLevel> = {
  CRITICAL: "critical",
  HIGH: "high",
  MODERATE: "medium",
  MEDIUM: "medium",
  LOW: "low",
};
const SAFE_TEXT = /^[@\w.:/~+-]{1,214}$/;
const FETCH_AT_ONCE = 8;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const plain = (v: string): string => (SAFE_TEXT.test(v) ? v : "?");
const isBlocking = (level: OsvLevel): boolean => level === "critical" || level === "high";

/** The severity label GitHub puts on a GHSA record, top level or on an affected package. */
function labelOf(doc: Record<string, unknown>): OsvLevel | null {
  const places = [doc.database_specific];
  if (Array.isArray(doc.affected))
    places.push(...doc.affected.map((a) => isRecord(a) && a.database_specific));
  for (const place of places) {
    const label = isRecord(place) && typeof place.severity === "string" ? place.severity : "";
    const level = LABELS[label.toUpperCase()];
    if (level) return level;
  }
  return null;
}

/** Rate one OSV record. `MAL-` is critical whatever it says; no severity at all is high. */
export function rateOsvRecord(id: string, doc: unknown): RatedRecord {
  const body = isRecord(doc) ? doc : {};
  const aliases = Array.isArray(body.aliases)
    ? body.aliases.filter((a): a is string => typeof a === "string")
    : [];
  const withdrawn = typeof body.withdrawn === "string" && body.withdrawn !== "";
  if (id.startsWith("MAL-")) return { id, aliases, level: "critical", rated: true, withdrawn };
  const label = labelOf(body);
  return { id, aliases, level: label ?? "high", rated: label !== null, withdrawn };
}

function covers(record: RatedRecord, active: Set<string>): boolean {
  if (record.id.startsWith("MAL-")) return false;
  return active.has(record.id) || record.aliases.some((a) => active.has(a));
}

/** Split the findings into those that fail the gate and those an active exception covers. */
export function judgeFindings(
  findings: LockfileFinding[],
  exceptions: AuditException[],
  now: Date,
): { failing: LockfileFinding[]; excused: LockfileFinding[] } {
  const active = new Set(
    exceptions.filter((e) => endOfDay(e.expires) >= now.getTime()).map((e) => e.advisory),
  );
  const failing: LockfileFinding[] = [];
  const excused: LockfileFinding[] = [];
  for (const finding of findings) {
    if (finding.record.withdrawn || !isBlocking(finding.record.level)) continue;
    (covers(finding.record, active) ? excused : failing).push(finding);
  }
  return { failing, excused };
}

/** `package-lock.json` at the root and in each `packages/<name>/`, as paths relative to root. */
function lockfilePaths(root: string, deps: GateDeps): string[] {
  const nested = deps
    .listDir(join(root, "packages"))
    .sort()
    .map((name) => join("packages", name, "package-lock.json"))
    .filter((path) => deps.readText(join(root, path)) !== null);
  return ["package-lock.json", ...nested];
}

/** The third-party packages a lockfile installs, or a reason it cannot be read. */
export function lockfilePackages(text: string | null): PackageRef[] | string {
  if (text === null) return "not found";
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch {
    return "not valid JSON";
  }
  const graph = isRecord(lock) ? graphFromNpmLock(lock as NpmLock, {}) : null;
  if (!graph) return "no flat package list (lockfile version 2 or 3 is needed)";
  return [...graph.nodes.values()]
    .filter((n) => n.name !== "" && n.version !== "")
    .map((n) => ({ name: n.name, version: n.version }));
}

async function fetchRecords(
  ids: string[],
  deps: GateDeps,
): Promise<{ records: Map<string, RatedRecord>; errors: string[] }> {
  const records = new Map<string, RatedRecord>();
  const errors: string[] = [];
  for (let i = 0; i < ids.length; i += FETCH_AT_ONCE) {
    const chunk = ids.slice(i, i + FETCH_AT_ONCE);
    const docs = await Promise.allSettled(
      chunk.map((id) => deps.getJson(OSV_VULN_URL + encodeURIComponent(id))),
    );
    docs.forEach((doc, n) => {
      if (doc.status === "fulfilled") records.set(chunk[n], rateOsvRecord(chunk[n], doc.value));
      else errors.push(`${plain(chunk[n])} could not be fetched`);
    });
  }
  return { records, errors };
}

function readExceptions(root: string, deps: GateDeps, now: Date) {
  const text = deps.readText(join(root, "audit-exceptions.json"));
  if (text === null) return { exceptions: [], problems: [] };
  try {
    return parseAuditExceptions(JSON.parse(text), now);
  } catch {
    return { exceptions: [], problems: ["audit-exceptions.json is not valid JSON"] };
  }
}

const describe = (f: LockfileFinding): string => {
  const unrated = f.record.rated ? "" : ", no severity given";
  return `${f.lockfile}: ${plain(f.pkg)} ${plain(f.record.id)} (${f.record.level}${unrated})`;
};

interface Scan {
  /** `name@version` to the lockfiles that install it. */
  owners: Map<string, string[]>;
  refs: PackageRef[];
  problems: string[];
}

function scanLockfiles(root: string, deps: GateDeps): Scan {
  const scan: Scan = { owners: new Map(), refs: [], problems: [] };
  for (const path of lockfilePaths(root, deps)) {
    const packages = lockfilePackages(deps.readText(join(root, path)));
    if (typeof packages === "string") {
      scan.problems.push(`${path}: ${packages}`);
      continue;
    }
    for (const p of packages) {
      const key = `${p.name}@${p.version}`;
      if (!scan.owners.has(key)) scan.refs.push(p);
      scan.owners.set(key, [...(scan.owners.get(key) ?? []), path]);
    }
  }
  return scan;
}

function findingsOf(scan: Scan, found: Map<string, string[]>, records: Map<string, RatedRecord>) {
  const findings: LockfileFinding[] = [];
  for (const [pkg, ids] of found) {
    for (const id of ids) {
      const record = records.get(id);
      if (!record) continue;
      for (const lockfile of scan.owners.get(pkg) ?? []) findings.push({ lockfile, pkg, record });
    }
  }
  return findings;
}

/** Run the gate over the lockfiles under `root`. Exit code 0 only when every package was checked. */
export async function runOsvLockfileGate(root: string, deps: GateDeps): Promise<GateResult> {
  const now = deps.now();
  const scan = scanLockfiles(root, deps);
  const lookup = await loadAdvisories(scan.refs, deps.advisories);
  if (!lookup.checked) scan.problems.push(lookup.note ?? "OSV lookup did not finish");
  const ids = [...new Set([...lookup.found.values()].flat())].sort();
  const { records, errors } = await fetchRecords(ids, deps);
  scan.problems.push(...errors);
  const { exceptions, problems } = readExceptions(root, deps, now);
  const { failing, excused } = judgeFindings(
    findingsOf(scan, lookup.found, records),
    exceptions,
    now,
  );
  const lines = [
    `OSV: ${scan.refs.length} package version(s) checked, ${ids.length} advisory record(s) found`,
    ...problems.map((p) => `note: ${p}`),
    ...excused.map((f) => `excepted: ${describe(f)}`),
    ...failing.map((f) => `FAIL: ${describe(f)}`),
    ...scan.problems.map((p) => `NOT CHECKED: ${p}`),
  ];
  const clean = failing.length === 0 && scan.problems.length === 0;
  lines.push(clean ? "OSV gate passed" : "OSV gate failed");
  return { code: clean ? 0 : 1, lines };
}

/**
 * The real I/O. The advisory cache is neither read nor written: a nightly gate asks OSV afresh,
 * so a day-old "clean" answer never stands in for today's.
 */
export function defaultGateDeps(): GateDeps {
  const advisories: AdvisoryDeps = {
    ...defaultAdvisoryDeps(false),
    readCache: () => null,
    writeCache: () => undefined,
  };
  return {
    readText: (path) => {
      try {
        return readFileSync(path, "utf8");
      } catch {
        return null;
      }
    },
    listDir: (path) => {
      try {
        return readdirSync(path);
      } catch {
        return [];
      }
    },
    advisories,
    getJson: async (url) => {
      const res = await fetch(url, {
        signal: AbortSignal.timeout(20_000),
        headers: { accept: "application/json", "user-agent": "sandstream-kit" },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      if (text.length > 4 * 1024 * 1024) throw new Error("response larger than 4 MiB");
      return JSON.parse(text) as unknown;
    },
    now: () => new Date(),
  };
}
