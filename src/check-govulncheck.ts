/**
 * Go reachability through govulncheck (golang.org/x/vuln), when it is installed.
 *
 * OSV reports a Go advisory for every vulnerable module in go.mod. govulncheck also reads the code
 * and says whether it calls the vulnerable symbol. kit runs it only in a repository with a go.mod
 * at its root and only when `govulncheck` is already installed: kit never installs or downloads it.
 *
 * The JSON stream (`-format json`, protocol v1) is a series of objects with exactly one field each:
 * `config`, `progress`, `SBOM`, `osv` or `finding`. A finding's first trace frame is the vulnerable
 * symbol: with a `function` it is called, with only a `package` it is imported and not called, with
 * only a `module` it is required and not imported (golang.org/x/vuln internal/govulncheck).
 */
import { join } from "node:path";

import {
  reportText,
  scannerEvidence,
  scannerGap,
  scannerRecord,
  type ScannerGap,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import { reportedFindingLabels, type FindingSource } from "./reported-source-evidence.js";
import { isAirGap } from "./scanners.js";
import type { SecurityCheckResult } from "./security-types.js";
import { entryExists } from "./upstream-safe-read.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { resolveToolBin } from "./utils/resolveTool.js";

export const GOVULNCHECK_CHECK = "govulncheck (Go reachability)";
const BASE = { category: "dependency", name: GOVULNCHECK_CHECK } as const;
const ARGS = ["-format", "json", "-scan", "symbol", "./..."];
const LISTED = 5;
const SAFE_LABEL = /^[\w./~+-]{1,256}$/;
const CVE = /^CVE-\d{4}-\d{4,19}$/;
const LEVEL_RANK = { module: 1, package: 2, symbol: 3 } as const;

type Level = keyof typeof LEVEL_RANK;

export interface GoVuln {
  id: string;
  level: Level;
  module?: string;
  version?: string;
  fixed?: string;
}

export interface GovulncheckReport extends ScannerReport {
  vulns: GoVuln[];
  /** CVE aliases by advisory id, from the stream's `osv` messages. */
  aliases: Map<string, string[]>;
}

export interface KevResult {
  kev: Set<string>;
  note?: string;
}

const safe = (value: unknown): string | undefined =>
  typeof value === "string" && SAFE_LABEL.test(value) ? value : undefined;

// ── The stream ─────────────────────────────────────────────────────────────

interface SplitState {
  depth: number;
  inString: boolean;
  escaped: boolean;
}

function stepString(state: SplitState, ch: string): void {
  if (state.escaped) state.escaped = false;
  else if (ch === "\\") state.escaped = true;
  else if (ch === '"') state.inString = false;
}

/** True when a top-level value closes here, undefined when the brackets do not balance. */
function stepValue(state: SplitState, ch: string): boolean | undefined {
  if (ch === '"') state.inString = true;
  else if (ch === "{" || ch === "[") state.depth++;
  else if (ch === "}" || ch === "]") {
    state.depth--;
    if (state.depth < 0) return undefined;
    return state.depth === 0;
  }
  return false;
}

const WHITESPACE = new Set([" ", "\n", "\r", "\t"]);

type Step = "bad" | "open" | "close" | "inside";

/** At the top level only whitespace and the start of an object may appear. */
function advance(state: SplitState, ch: string): Step {
  if (state.inString) {
    stepString(state, ch);
    return "inside";
  }
  const top = state.depth === 0;
  if (top && WHITESPACE.has(ch)) return "inside";
  if (top && ch !== "{") return "bad";
  const closed = stepValue(state, ch);
  if (closed === undefined) return "bad";
  if (top) return "open";
  return closed ? "close" : "inside";
}

/** Split concatenated JSON objects (govulncheck prints indented objects back to back). */
export function splitJsonStream(text: string): string[] | undefined {
  const values: string[] = [];
  const state: SplitState = { depth: 0, inString: false, escaped: false };
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const step = advance(state, text[i]);
    if (step === "bad") return undefined;
    if (step === "open") start = i;
    else if (step === "close") values.push(text.slice(start, i + 1));
  }
  return state.depth === 0 && !state.inString ? values : undefined;
}

// ── Messages ───────────────────────────────────────────────────────────────

interface Reading {
  config?: Record<string, unknown>;
  vulns: Map<string, GoVuln>;
  aliases: Map<string, string[]>;
  invalid: number;
}

function frameLevel(frame: Record<string, unknown>): Level | undefined {
  if (reportText(frame.function)) return "symbol";
  if (reportText(frame.package)) return "package";
  return reportText(frame.module) ? "module" : undefined;
}

function readFinding(finding: unknown, reading: Reading): boolean {
  if (!scannerRecord(finding) || !Array.isArray(finding.trace)) return false;
  const id = safe(finding.osv);
  const frame: unknown = finding.trace[0];
  if (!id || !scannerRecord(frame)) return false;
  const level = frameLevel(frame);
  if (!level) return false;
  const previous = reading.vulns.get(id);
  if (previous && LEVEL_RANK[previous.level] >= LEVEL_RANK[level]) return true;
  reading.vulns.set(id, {
    id,
    level,
    module: safe(frame.module),
    version: safe(frame.version),
    fixed: safe(finding.fixed_version),
  });
  return true;
}

function readOsv(entry: unknown, reading: Reading): boolean {
  if (!scannerRecord(entry) || !safe(entry.id)) return false;
  const aliases = Array.isArray(entry.aliases) ? entry.aliases : [];
  const cves = aliases.filter(
    (alias): alias is string => typeof alias === "string" && CVE.test(alias),
  );
  reading.aliases.set(entry.id as string, cves);
  return true;
}

function readMessage(message: Record<string, unknown>, reading: Reading): boolean {
  const keys = Object.keys(message);
  if (keys.length !== 1) return false;
  const [key] = keys;
  const value = message[key];
  if (key === "config") {
    if (!scannerRecord(value) || reading.config) return false;
    reading.config = value;
    return true;
  }
  if (key === "finding") return readFinding(value, reading);
  if (key === "osv") return readOsv(value, reading);
  // `progress`, `SBOM` and message kinds added later carry no finding.
  return true;
}

function parseMessages(values: string[], reading: Reading): boolean {
  for (const raw of values) {
    let message: unknown;
    try {
      message = JSON.parse(raw);
    } catch {
      return false;
    }
    if (!scannerRecord(message) || !readMessage(message, reading)) reading.invalid++;
  }
  return true;
}

function configGap(
  config: Record<string, unknown> | undefined,
): Pick<ScannerReport, "gap" | "note"> {
  if (!config) return { gap: "malformed", note: "govulncheck stream has no config message" };
  const protocol = config.protocol_version;
  if (typeof protocol !== "string" || !/^v1\./.test(protocol))
    return { gap: "unsupported", note: "govulncheck stream is not JSON protocol v1" };
  if (config.scan_level !== "symbol")
    return { gap: "partial", note: "govulncheck did not scan at symbol level" };
  return {};
}

/** Read govulncheck `-format json` output into advisories by their deepest level of use. */
export function readGovulncheckStream(stdout: string): GovulncheckReport {
  const reading: Reading = { vulns: new Map(), aliases: new Map(), invalid: 0 };
  const empty = { count: 0, vulns: [], aliases: reading.aliases };
  if (!stdout.trim()) return { ...empty, gap: "missing", note: "govulncheck produced no report" };
  const values = splitJsonStream(stdout);
  if (!values || !parseMessages(values, reading)) return { ...empty, gap: "malformed" };
  const vulns = [...reading.vulns.values()].sort((a, b) => a.id.localeCompare(b.id));
  const count = vulns.filter((v) => v.level === "symbol").length;
  const report: GovulncheckReport = { count, vulns, aliases: reading.aliases };
  const gap = configGap(reading.config);
  if (gap.gap) return { ...report, ...gap };
  if (reading.invalid > 0)
    return { ...report, gap: "partial", note: "govulncheck stream contained invalid records" };
  return report;
}

// ── The row ────────────────────────────────────────────────────────────────

function describe(vuln: GoVuln, cves: string[], kev: Set<string>): string {
  const parts = [`${vuln.module ?? "?"} ${vuln.version ?? "?"}`];
  parts.push(vuln.fixed ? `fixed in ${vuln.fixed}` : "no fixed version");
  const listed = cves.filter((cve) => kev.has(cve));
  if (listed.length) parts.push(`${listed.join(", ")} in CISA KEV or ENISA EU KEV`);
  return `${vuln.id} (${parts.join(", ")})`;
}

function unreachableText(count: number): string {
  if (count === 0) return "";
  const noun = count === 1 ? "advisory" : "advisories";
  return `${count} ${noun} in imported or required modules not reachable from your code`;
}

function calledSources(called: GoVuln[]): FindingSource[] {
  return called.map((vuln) => ({
    severity: "high",
    ...(vuln.module && {
      package: {
        ecosystem: "go",
        name: vuln.module,
        ...(vuln.version && { version: vuln.version }),
      },
    }),
    evidence: reportedFindingLabels("go.mod", vuln.id),
  }));
}

/**
 * The row for a complete or partial report. A called advisory takes kit's rating for an advisory
 * without a CVSS score (high, as the OSV row does: the Go database gives none). An advisory that is
 * only imported or required is informational: the row names the count and does not warn for it.
 */
function govulncheckRow(report: GovulncheckReport, intel: KevResult): SecurityCheckResult {
  const called = report.vulns.filter((v) => v.level === "symbol");
  const unreachable = unreachableText(report.vulns.length - called.length);
  if (called.length === 0) {
    const detail = "no Go vulnerability is called from your code";
    return { ...BASE, status: "pass", detail: unreachable ? `${detail}; ${unreachable}` : detail };
  }
  const cvesOf = (vuln: GoVuln) => report.aliases.get(vuln.id) ?? [];
  const named = called.slice(0, LISTED).map((v) => describe(v, cvesOf(v), intel.kev));
  const more = called.length > LISTED ? ` +${called.length - LISTED} more` : "";
  const noun = called.length === 1 ? "vulnerability" : "vulnerabilities";
  const tail = [unreachable, intel.note].filter(Boolean).join("; ");
  const aliases = [...new Set(called.flatMap(cvesOf))];
  return {
    ...BASE,
    status: "warn",
    severity: "high",
    detail:
      `${called.length} Go ${noun} called from your code, no CVSS score: ` +
      sanitizeDisplayText(named.join(", ") + more) +
      (tail ? `; ${tail}` : ""),
    suggestion:
      "govulncheck -show traces ./... prints each call path; upgrade to the fixed versions",
    findingSources: calledSources(called),
    affected: called.map((v) => ({ name: v.module ?? "?", version: v.version ?? "?" })),
    ...(aliases.length && { aliases }),
  };
}

// ── Running it ─────────────────────────────────────────────────────────────

function enabled(value: string | undefined): boolean {
  return ["1", "true", "on", "yes"].includes((value ?? "").trim().toLowerCase());
}

/** The go command that govulncheck starts must not fetch a toolchain or, when asked, modules. */
export function govulncheckEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...env, GOTOOLCHAIN: "local" };
  if (enabled(env.KIT_NO_DOWNLOAD)) out.GOPROXY = "off";
  return out;
}

function notChecked(reason: string): SecurityCheckResult {
  // OSV still reports the Go advisories by module, so a missing reachability pass is shown and
  // does not gate. `didNotRun` is kept for a scanner that started and failed.
  return {
    ...BASE,
    status: "skip",
    detail: `not checked: ${reason}, so whether your code calls a vulnerable Go symbol is unknown (osv-scanner reports Go advisories by module)`,
    evidenceStatus: "unavailable",
  };
}

function lastStderrLine(run: ExecResult): string | undefined {
  const lines = run.stderr.split(/\r?\n/).map((line) => line.trim());
  const said = lines.filter(Boolean).at(-1);
  return said ? sanitizeDisplayText(said).slice(0, 200) : undefined;
}

function runGap(report: GovulncheckReport, run: ExecResult): ScannerGap | undefined {
  const gap = scannerGap(report, run);
  if (!gap || run.ok || run.timedOut || run.truncated || run.didNotStart) return gap;
  const said = lastStderrLine(run);
  return said ? { ...gap, reason: `${gap.reason}: ${said}` } : gap;
}

/** CISA KEV and ENISA EU KEV marks from kit's exploit-intel cache only: `kit check` fetches no feed for this. */
async function cachedKev(cves: string[]): Promise<KevResult> {
  if (cves.length === 0 || process.env.KIT_EXPLOIT_INTEL === "0") return { kev: new Set() };
  const { defaultIntelDeps, loadExploitIntel } = await import("./exploit-intel.js");
  const intel = await loadExploitIntel(cves, defaultIntelDeps(true));
  const kev = new Set(intel.kev.keys());
  if (intel.kevChecked && intel.euKevChecked) return { kev };
  return {
    kev,
    note: "CISA KEV and ENISA EU KEV read from cache only and the cache is not current (kit scan refreshes it)",
  };
}

const defaultTools = { resolve: resolveToolBin, exec: execFileNoThrow, kev: cachedKev };

async function scan(
  root: string,
  tools: typeof defaultTools,
  env: NodeJS.ProcessEnv,
): Promise<SecurityCheckResult> {
  if (isAirGap(env)) return notChecked("air gap (govulncheck queries vuln.go.dev)");
  const bin = await tools.resolve("govulncheck");
  if (!bin) return notChecked("govulncheck not installed");
  const run = await tools.exec(bin, ARGS, {
    cwd: root,
    env: govulncheckEnv(env),
    timeout: 300_000,
    maxBuffer: 32 * 1024 * 1024,
  });
  const report = readGovulncheckStream(run.stdout);
  const gap = runGap(report, run);
  const called = report.vulns.filter((v) => v.level === "symbol");
  const intel = await tools.kev(called.flatMap((v) => report.aliases.get(v.id) ?? []));
  return scannerEvidence(govulncheckRow(report, intel), report.count, gap);
}

/** No row outside a Go module; a visible not-checked row when govulncheck is absent. */
export async function checkGovulncheck(
  root: string,
  tools = defaultTools,
  env: NodeJS.ProcessEnv = process.env,
): Promise<SecurityCheckResult[]> {
  if (!entryExists(join(root, "go.mod"))) return [];
  try {
    return [await scan(root, tools, env)];
  } catch {
    const row = { ...BASE, status: "warn", detail: "" } as const;
    return [scannerEvidence(row, 0, { status: "unavailable", reason: "govulncheck did not run" })];
  }
}
