import { mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { ingestStrict } from "./adapters/ingest.js";
import { sarifFindings, type SarifRun } from "./adapters/ingest-sarif.js";
import { reportText, scannerObject, scannerRecord } from "./check-scanner-evidence.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import { SARIF_FINDING_SOURCES_PROPERTY } from "./sarif-source-evidence.js";
import {
  readSemgrepDocument,
  semgrepFindingLevel,
  semgrepSourceEvidence,
} from "./semgrep-report.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_SARIF_BYTES = 64 * 1024 * 1024;
type Run = (args: string[], cwd: string) => Promise<ScannerProcess>;
type PartialEvidence = Extract<ScannerEvidence, { status: "partial" }>;
const priority = { note: 0, warning: 1, error: 2, critical: 3 } as const;
type Level = keyof typeof priority;

function partial(
  reason: string,
  reportGap: PartialEvidence["reportGap"] = "partial",
): PartialEvidence {
  return { status: "partial", reportGap, reason };
}

function fileInScope(root: string, name: string): boolean {
  if (name.split(/[\\/]/).includes("..")) return false;
  try {
    const path = realpathSync(resolve(root, name));
    const local = relative(root, path);
    return (
      local !== ".." &&
      !local.startsWith(".." + sep) &&
      !isAbsolute(local) &&
      statSync(path).isFile()
    );
  } catch {
    return false;
  }
}

type Location = { path: string; line?: number; column?: number };
type MatchIdentity = Location & { id: string };
type Match = MatchIdentity & { level: Level; start: unknown };

function coordinate(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

function pathKey(path: string): string {
  return path.replaceAll("\\", "/").replace(/^(?:\.\/)+/, "");
}

function nativeMatch(value: unknown): Match | undefined {
  if (!scannerRecord(value) || !scannerRecord(value.extra)) return undefined;
  const { check_id: id, path, start } = value;
  const kind = semgrepFindingLevel(value);
  if (!reportText(id) || !reportText(path) || !kind) return undefined;
  const level =
    kind === "blocking"
      ? value.extra.severity === "CRITICAL"
        ? "critical"
        : "error"
      : kind === "warning"
        ? "warning"
        : "note";
  return { id, path: pathKey(path), ...nativeCoordinates(start), level, start };
}

function nativeCoordinates(value: unknown): Omit<Location, "path"> {
  return scannerRecord(value)
    ? { line: coordinate(value.line), column: coordinate(value.col) }
    : {};
}

function sarifLocation(value: unknown): Location | undefined {
  if (!scannerRecord(value)) return undefined;
  const { artifactLocation, region } = value;
  if (!scannerRecord(artifactLocation) || !reportText(artifactLocation.uri)) return undefined;
  if (!scannerRecord(region)) return undefined;
  try {
    return {
      path: pathKey(decodeURI(artifactLocation.uri)),
      line: coordinate(region.startLine),
      column: coordinate(region.startColumn),
    };
  } catch {
    return undefined;
  }
}

function sarifMatch(value: unknown): MatchIdentity | undefined {
  if (!scannerRecord(value) || !reportText(value.ruleId) || !Array.isArray(value.locations))
    return undefined;
  const location = value.locations[0];
  if (!scannerRecord(location)) return undefined;
  const target = sarifLocation(location.physicalLocation);
  return target && { ...target, id: value.ruleId };
}

function key({ id, path, line, column }: MatchIdentity): string {
  return JSON.stringify([id, path, line, column]);
}

const fallbackSeverity = {
  critical: "critical",
  error: "high",
  warning: "medium",
  note: "low",
} as const;

function fallbackProperties({ id, path, level, start }: Match) {
  const cvss = level === "critical" ? { "security-severity": "9.5" } : undefined;
  const evidence = semgrepSourceEvidence(path, start, id);
  if (evidence.status !== "invalid") return cvss;
  return {
    ...cvss,
    [SARIF_FINDING_SOURCES_PROPERTY]: [{ severity: fallbackSeverity[level], evidence }],
  };
}

const normalizedPriority = { critical: 3, high: 2, medium: 1, low: 0 } as const;
type Reconciliation = { missing: Match[]; complete: boolean };
/** One SARIF result: its identity, the severity kit reads from it, and whether a mark suppresses it. */
type SarifEntry = { key?: string; severity?: number; suppressed: boolean; claimed?: boolean };

function sarifEntry(run: Record<string, unknown>, result: unknown): SarifEntry {
  const record = scannerRecord(result) ? result : {};
  const suppressed = Array.isArray(record.suppressions) && record.suppressions.length > 0;
  const match = sarifMatch(result);
  if (!match) return { suppressed };
  try {
    const single = { ...run, results: [{ ...record, suppressions: undefined }] } as SarifRun;
    const [finding] = sarifFindings({ runs: [single] });
    const severity = finding?.severity && normalizedPriority[finding.severity];
    return { key: key(match), severity, suppressed };
  } catch {
    return { suppressed };
  }
}

function sarifEntries(runs: unknown[]): Map<string | undefined, SarifEntry[]> {
  const byKey = new Map<string | undefined, SarifEntry[]>();
  for (const run of runs) {
    if (!scannerRecord(run) || !Array.isArray(run.results)) continue;
    for (const result of run.results) {
      const entry = sarifEntry(run, result);
      byKey.set(entry.key, [...(byKey.get(entry.key) ?? []), entry]);
    }
  }
  return byKey;
}

/** Claims the least severe unclaimed SARIF result at the native row's location that is not milder. */
function claim(entries: Map<string | undefined, SarifEntry[]>, match: Match): boolean {
  if (match.line === undefined) return false;
  let best: SarifEntry | undefined;
  for (const entry of entries.get(key(match)) ?? []) {
    if (entry.claimed || entry.severity === undefined || entry.severity < priority[match.level])
      continue;
    if (!best || entry.severity < best.severity!) best = entry;
  }
  if (best) best.claimed = true;
  return best !== undefined;
}

/**
 * Pairs each native JSON row with one SARIF result of the same rule, path, line and column. Counts
 * cannot be compared: Semgrep OSS gives every result the fingerprint `requires login`, so the
 * normalized findings collapse, and its JSON leaves out results that a `nosemgrep` mark suppresses.
 * A SARIF result no row claims is accepted only when it carries a suppression.
 */
function reconcile(native: Match[], runs: unknown[], ingested: boolean): Reconciliation {
  if (!ingested || !runs.length || !runs.every(semgrepRun))
    return { missing: native, complete: false };
  const entries = sarifEntries(runs);
  const missing = native.filter((match) => !claim(entries, match));
  const unexplained = [...entries.values()]
    .flat()
    .some((entry) => !entry.claimed && !(entry.suppressed && entry.key));
  return { missing, complete: missing.length === 0 && !unexplained };
}

function fallbackRun(matches: Match[]) {
  return {
    tool: { driver: { name: "Semgrep" } },
    results: matches.map((match) => ({
      ruleId: match.id,
      level: match.level === "critical" ? "error" : match.level,
      properties: fallbackProperties(match),
      message: { text: "Semgrep reported a rule finding" },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: match.path },
            ...(match.line === undefined
              ? {}
              : { region: { startLine: match.line, startColumn: match.column } }),
          },
        },
      ],
    })),
  };
}

function scopeEvidence(
  root: string,
  { coverage, document }: ReturnType<typeof readSemgrepDocument>,
  rows: (Match | undefined)[],
): ScannerEvidence {
  const scanned = scannerRecord(document?.paths) ? document.paths.scanned : undefined;
  if (coverage.gap === "missing" && Array.isArray(scanned) && !scanned.length && !rows.length)
    return { status: "not-applicable", reason: "Semgrep reported no scanned files" };
  if (coverage.gap)
    return partial(
      coverage.note ?? "Semgrep did not produce complete native coverage",
      coverage.gap === "unavailable" ? "partial" : coverage.gap,
    );
  const paths = new Set(Array.isArray(scanned) ? scanned.filter(reportText).map(pathKey) : []);
  if (
    ![...paths].every((path) => fileInScope(root, path)) ||
    rows.some((row) => !row || row.line === undefined || !paths.has(row.path))
  )
    return partial("Semgrep reported inconsistent or out-of-scope source paths");
  return { status: "complete", fileCount: paths.size };
}

function semgrepRun(run: unknown): boolean {
  if (!scannerRecord(run) || !scannerRecord(run.tool) || !scannerRecord(run.tool.driver))
    return false;
  const name = run.tool.driver.name;
  return typeof name === "string" && /^Semgrep(?:\s|$)/i.test(name);
}

function pairedOutput(root: string, native: string, sarif: string) {
  const read = readSemgrepDocument(native);
  const { document } = read;
  const rows = Array.isArray(document?.results) ? document.results.map(nativeMatch) : [];
  const evidence = scopeEvidence(root, read, rows);
  const checked = ingestStrict("sarif", sarif);
  const parsed = checked.ok ? scannerObject(sarif) : undefined;
  const runs = Array.isArray(parsed?.runs) ? parsed.runs : [];
  const paired = reconcile(
    rows.filter((row) => row !== undefined),
    runs,
    checked.ok && !checked.coverage,
  );
  if (checked.ok && !checked.coverage && paired.complete) return { stdout: sarif, evidence };
  return {
    stdout: JSON.stringify({ version: "2.1.0", runs: [...runs, fallbackRun(paired.missing)] }),
    evidence:
      evidence.status === "partial" ? evidence : partial("Semgrep SARIF coverage was incomplete"),
  };
}

function readSarif(path: string): string {
  try {
    const bytes = readRegularFileBytesIfPresent(path, MAX_SARIF_BYTES);
    return bytes ? new TextDecoder("utf-8", { fatal: true }).decode(bytes) : "";
  } catch {
    return "";
  }
}

function removeWorkspace(path: string): boolean {
  try {
    rmSync(path, { recursive: true, force: true, maxRetries: 3 });
    return true;
  } catch {
    return false;
  }
}

export async function runSemgrepWithCoverage(
  cwd: string,
  args: string[],
  run: Run,
): Promise<ScannerProcess> {
  let root: string;
  let work: string;
  try {
    root = realpathSync(cwd);
    work = mkdtempSync(join(tmpdir(), "kit-semgrep-report-"));
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "Unable to prepare Semgrep report workspace",
      noNumericExitStatus: true,
    };
  }
  let output: ScannerProcess;
  let removed: boolean;
  try {
    const path = join(work, "report.sarif");
    writeFileSync(path, "", { flag: "wx", mode: 0o600 });
    const process = await run([...args, "--sarif-output", path], root);
    output = { ...process, ...pairedOutput(root, process.stdout, readSarif(path)) };
  } catch {
    output = {
      ok: false,
      stdout: "",
      stderr: "Unable to collect Semgrep reports",
      noNumericExitStatus: true,
    };
  } finally {
    removed = removeWorkspace(work);
  }
  return removed
    ? output
    : { ...output, evidence: partial("Semgrep report workspace cleanup failed") };
}
