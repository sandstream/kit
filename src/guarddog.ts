import type { SecurityCheckResult } from "./check-security.js";
import {
  reportText,
  scannerEvidence,
  scannerGap,
  scannerRecord,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import { findingEvidenceSchema } from "./finding-evidence.js";
import {
  reportedPositionOrLabels,
  validatedFindingLabel,
  type FindingSource,
  type SourceEvidence,
} from "./reported-source-evidence.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import { parseJsonObject } from "./utils/json-object.js";

export const GUARDDOG_CHECK = { category: "supply-chain", name: "guarddog (malware)" } as const;
export type GuardDogEcosystem = "npm" | "pypi";

/** Reviewed exceptions for one scan (see guarddog-exceptions.ts). */
export interface GuardDogWaiver {
  /** True when a reviewed exception covers this source finding. */
  finding(dependency: string, version: string, rule: string, location: string): boolean;
  /** Text for the check detail: what was excepted, and entries that no longer apply. */
  summary(): string;
}

/** A waiver bound to one package row of the report: rule and finding location. */
type RowWaiver = (rule: string, location: string) => boolean;
type RuleResults = Array<[string, unknown]>;

interface GuardDogScope {
  ecosystem: GuardDogEcosystem;
  selectors: Map<string, Set<string>>;
  gap?: "malformed" | "partial";
}

const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
const MAX_REPORT_BYTES = 64 * 1024 * 1024;

const NPM_NAME = /^(?:@[a-z\d_~][a-z\d._~-]*\/)?[a-z\d_~][a-z\d._~-]*$/i;
const NPM_ALIAS = /^npm:((?:@[^/@\s]+\/)?[^@/\s]+)(?:@(.+))?$/;
const NPM_SELECTOR = /^(?!\.)[a-z\d.^~<>=|*+ -]*$/i;
const NPM_VERSION =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[\da-z-]+(?:\.[\da-z-]+)*)?(?:\+[\da-z-]+(?:\.[\da-z-]+)*)?$/i;
const PYPI_NAME = /^[a-z\d](?:[a-z\d._-]*[a-z\d])?$/i;
const PYPI_REQUIREMENT =
  /^([a-z\d](?:[a-z\d._-]*[a-z\d])?)(?:\s*\[[a-z\d._,\s-]+\])?\s*(?:(===|==|!=|~=|<=|>=|<|>)\s*([\w.*!+-]+))?\s*(?:;[^#\\]+)?$/i;
// The report gives packaging.version.Version's normalized version, without a leading v.
const PYPI_VERSION =
  /^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-z\d]+(?:\.[a-z\d]+)*)?$/i;

function normalizeName(ecosystem: GuardDogEcosystem, name: string): string {
  return ecosystem === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name;
}

function addValue(map: Map<string, Set<string>>, key: string, value: string): void {
  const values = map.get(key) ?? new Set<string>();
  values.add(value);
  map.set(key, values);
}

function pypiScope(scope: GuardDogScope, raw: Uint8Array): GuardDogScope {
  let manifest: string;
  try {
    manifest = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    return { ...scope, gap: "malformed" };
  }
  for (const rawLine of manifest.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const requirement = PYPI_REQUIREMENT.exec(line);
    // GuardDog skips indented requirements and pip directives. A comma-separated
    // specifier set also falls outside its single-Specifier resolver.
    if (!requirement || !/^\w/.test(rawLine)) {
      scope.gap = "partial";
      continue;
    }
    const [, name, operator, version] = requirement;
    addValue(scope.selectors, normalizeName("pypi", name), operator ? operator + version : "");
  }
  return scope;
}

function npmScope(scope: GuardDogScope, raw: Uint8Array): GuardDogScope {
  const parsed = parseJsonObject(raw, MAX_MANIFEST_BYTES);
  if ("issues" in parsed) return { ...scope, gap: "malformed" };
  const manifest = parsed.value;
  for (const key of ["dependencies", "devDependencies"]) {
    const group = manifest[key];
    if (group === undefined) continue;
    if (!scannerRecord(group)) return { ...scope, gap: "malformed" };
    for (const [name, spec] of Object.entries(group)) {
      if (!NPM_NAME.test(name) || typeof spec !== "string") return { ...scope, gap: "malformed" };
      const alias = NPM_ALIAS.exec(spec);
      const dependency = alias?.[1] ?? name;
      const selector = (alias ? (alias[2] ?? "*") : spec).trim();
      if (!NPM_NAME.test(dependency) || !NPM_SELECTOR.test(selector)) {
        scope.gap = "partial";
        continue;
      }
      addValue(scope.selectors, dependency, selector);
    }
  }
  return scope;
}

export function guardDogScope(ecosystem: GuardDogEcosystem, raw: Buffer | string): GuardDogScope {
  const scope: GuardDogScope = { ecosystem, selectors: new Map() };
  const bytes = typeof raw === "string" ? Buffer.from(raw) : raw;
  if (bytes.byteLength > MAX_MANIFEST_BYTES) return { ...scope, gap: "malformed" };
  return ecosystem === "npm" ? npmScope(scope, bytes) : pypiScope(scope, bytes);
}

function exactVersion(ecosystem: GuardDogEcosystem, selector: string): string | undefined {
  if (ecosystem === "npm") {
    const version = selector.replace(/^(?:=\s*)?v?/, "");
    return NPM_VERSION.test(version) ? version : undefined;
  }
  const pin = /^===?([^*]+)$/.exec(selector);
  return pin?.[1];
}

/** Numeric PyPI release segments compare with zero padding, e.g. 1.2 equals 1.2.0. */
function pypiVersionKey(version: string): string {
  return version
    .toLowerCase()
    .replace(
      /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$/i,
      (_, epoch: string | undefined, release: string, suffix: string) => {
        const normalized = release
          .split(".")
          .map((part) => part.replace(/^0+(?=\d)/, ""))
          .join(".");
        const epochNumber = epoch?.replace(/^0+(?=\d)/, "");
        return (
          (epochNumber && epochNumber !== "0" ? epochNumber + "!" : "") +
          normalized.replace(/(?:\.0)+$/, "") +
          suffix
        );
      },
    );
}

function coversSelectors(
  ecosystem: GuardDogEcosystem,
  observed: Set<string>,
  selectors: Set<string>,
): boolean {
  for (const selector of selectors) {
    const exact = exactVersion(ecosystem, selector);
    if (exact === undefined) {
      // GuardDog resolves one selector to registry versions. Its report does not
      // say which selector produced each version when several selectors were merged.
      if (selectors.size !== 1) return false;
      continue;
    }
    if (ecosystem === "npm") {
      if (!observed.has(exact)) return false;
    } else {
      const key = selector.startsWith("===")
        ? (version: string) => version.toLowerCase()
        : pypiVersionKey;
      if (![...observed].some((version) => key(version) === key(exact))) return false;
    }
  }
  return true;
}

function sourceFinding(value: unknown): boolean {
  return (
    scannerRecord(value) &&
    (value.location === undefined || reportText(value.location)) &&
    typeof value.code === "string" &&
    typeof value.message === "string"
  );
}

function parseVerifyEntries(stdout: string): unknown[] | undefined {
  // npm and PyPI verify both emit arrays of dependency/version/result envelopes.
  const raw = stdout.trim();
  if (!raw.startsWith("[") || !raw.endsWith("]")) return undefined;
  // Reuse the bounded JSON reader and reject extra keys outside the wrapped array.
  const prefix = '{"entries":';
  const parsed = parseJsonObject(
    Buffer.from(prefix + stdout + "}"),
    MAX_REPORT_BYTES + prefix.length + 1,
  );
  if ("issues" in parsed || Object.keys(parsed.value).length !== 1) return undefined;
  return Array.isArray(parsed.value.entries) ? parsed.value.entries : undefined;
}

function guardDogRule(value: string): string | undefined {
  if (!findingEvidenceSchema.shape.pattern.safeParse(value).success) return undefined;
  return validatedFindingLabel(value);
}

function validRuleResult([pattern, value]: [string, unknown]): boolean {
  if (reportText(value)) return guardDogRule(pattern) !== undefined;
  if (Array.isArray(value)) {
    return (
      (value.length === 0 || guardDogRule(pattern) !== undefined) && value.every(sourceFinding)
    );
  }
  return value === null || (scannerRecord(value) && Object.keys(value).length === 0);
}

function hasRuleFinding(value: unknown): boolean {
  return reportText(value) || (Array.isArray(value) && value.some(sourceFinding));
}

/** GuardDog 3 capability rules describe inventory. Count threats and metadata as indicators. */
function isIndicatorRule(rule: string): boolean {
  return !rule.startsWith("capability-");
}

function guardDogPosition(location: unknown, pattern?: string): SourceEvidence {
  if (!pattern) return { status: "invalid" };
  if (location === undefined) return reportedPositionOrLabels(undefined, undefined, pattern);
  const invalid = () => reportedPositionOrLabels(undefined, null, pattern);
  if (typeof location !== "string" || location.length > 1024) return invalid();
  const separator = location.lastIndexOf(":");
  const file = separator < 0 ? location : location.slice(0, separator);
  if (/^(?:[\\/]|[a-z]:)/i.test(file) || file.split(/[\\/]/).includes("..")) return invalid();
  if (separator < 0) return reportedPositionOrLabels(file, undefined, pattern);
  const lineText = location.slice(separator + 1);
  if (!/^\d+$/.test(lineText) || String(Number(lineText)) !== lineText) return invalid();
  return reportedPositionOrLabels(file, Number(lineText), pattern);
}

function recordGuardDogSources(
  sources: Map<string, FindingSource>,
  indicators: RuleResults,
  pkg: FindingSource["package"],
): void {
  const add = (pattern: string, evidence: SourceEvidence) => {
    const key = JSON.stringify([pkg, pattern, evidence]);
    sources.set(key, { severity: "critical", ...(pkg && { package: pkg }), evidence });
  };
  let hasReportedFinding = false;
  for (const [pattern, findings] of indicators) {
    const rule = guardDogRule(pattern);
    if (reportText(findings)) {
      add(pattern, guardDogPosition(undefined, rule));
      hasReportedFinding = true;
    } else if (Array.isArray(findings)) {
      for (const finding of findings) {
        add(pattern, guardDogPosition(scannerRecord(finding) ? finding.location : null, rule));
        hasReportedFinding = true;
      }
    }
  }
  if (!hasReportedFinding) add("", { status: "missing" });
}

/** Use the same retained source hits for the count and the structured findings. */
function activeIndicators(indicators: RuleResults, waiver?: RowWaiver): RuleResults {
  if (!waiver) return indicators;
  return indicators.map(([rule, value]) => [
    rule,
    Array.isArray(value)
      ? value.filter(
          (hit) => !scannerRecord(hit) || !reportText(hit.location) || !waiver(rule, hit.location),
        )
      : value,
  ]);
}

function indicatorCount(indicators: RuleResults): number {
  let count = 0;
  for (const [, value] of indicators) {
    if (reportText(value)) count += 1;
    else if (Array.isArray(value)) count += value.length;
  }
  return count;
}

function issueTotal(issues: unknown): number | undefined {
  return typeof issues === "number" && Number.isSafeInteger(issues) && issues >= 0
    ? issues
    : undefined;
}

/** The indicator count, and whether kit could read the per-rule results. */
function ruleCount(issueCount: number | undefined, results: unknown, waiver?: RowWaiver) {
  const ruleResults = scannerRecord(results) ? Object.entries(results) : undefined;
  const indicators = ruleResults?.filter(([rule]) => isIndicatorRule(rule)) ?? [];
  if (
    issueCount !== undefined &&
    ruleResults?.every(validRuleResult) &&
    ruleResults.some(([, value]) => hasRuleFinding(value)) === issueCount > 0
  ) {
    const active = activeIndicators(indicators, waiver);
    return { count: indicatorCount(active), readable: true, indicators: active };
  }
  // Preserve GuardDog's reported count when its per-rule results are unreadable.
  const hasFinding = indicators.some(([, value]) => hasRuleFinding(value));
  return { count: Math.max(issueCount ?? 0, hasFinding ? 1 : 0), readable: false, indicators };
}

function countIndicators(
  result: Record<string, unknown>,
  waiver?: RowWaiver,
): Pick<ScannerReport, "count" | "gap"> & { indicators: RuleResults } {
  const { errors, results } = result;
  const issueCount = issueTotal(result.issues);
  const messages = scannerRecord(errors) ? Object.values(errors) : undefined;
  const { count, readable, indicators } = ruleCount(issueCount, results, waiver);
  const report = { count, indicators };
  if (issueCount === undefined || !messages || !messages.every(reportText)) {
    return { ...report, gap: "malformed" };
  }
  // A download failure has issues: 0 and an errors map, and can omit results.
  if (messages.length > 0) return { ...report, gap: "partial" };
  if (!readable) return { ...report, gap: "malformed" };
  return report;
}

function packageEnvelope(entry: unknown, namePattern: RegExp) {
  if (
    !scannerRecord(entry) ||
    !reportText(entry.dependency) ||
    !namePattern.test(entry.dependency) ||
    !reportText(entry.version) ||
    !scannerRecord(entry.result)
  )
    return undefined;
  return { dependency: entry.dependency, version: entry.version, result: entry.result };
}

function rowWaiver(
  waiver: GuardDogWaiver | undefined,
  dependency: string,
  version: string,
): RowWaiver | undefined {
  if (!waiver) return undefined;
  return (rule, location) => waiver.finding(dependency, version, rule, location);
}

function packageRows(entries: unknown[], ecosystem: GuardDogEcosystem, waiver?: GuardDogWaiver) {
  const namePattern = ecosystem === "npm" ? NPM_NAME : PYPI_NAME;
  const versionPattern = ecosystem === "npm" ? NPM_VERSION : PYPI_VERSION;
  const versions = new Map<string, Set<string>>();
  const findings = new Map<string, number>();
  const sources = new Map<string, FindingSource>();
  let malformed = false;
  let partial = false;
  let hasValidRow = false;
  for (const value of entries) {
    const entry = packageEnvelope(value, namePattern);
    if (!entry) {
      malformed = true;
      continue;
    }
    const name = normalizeName(ecosystem, entry.dependency);
    const version = ecosystem === "pypi" ? pypiVersionKey(entry.version) : entry.version;
    const outcome = countIndicators(
      entry.result,
      rowWaiver(waiver, entry.dependency, entry.version),
    );
    const identity = JSON.stringify([name, version]);
    findings.set(identity, Math.max(findings.get(identity) ?? 0, outcome.count));
    const validVersion = versionPattern.test(entry.version);
    if (outcome.count > 0) {
      const pkg = validVersion ? { ecosystem, name, version: entry.version } : undefined;
      recordGuardDogSources(sources, outcome.indicators, pkg);
    }
    if (outcome.gap === "malformed") {
      malformed = true;
      continue;
    }
    hasValidRow = true;
    const { package_version: packageVersion } = entry.result;
    if (
      outcome.gap ||
      !validVersion ||
      (packageVersion !== undefined && packageVersion !== entry.version)
    ) {
      partial = true;
      continue;
    }
    addValue(versions, name, entry.version);
  }

  const count = [...findings.values()].reduce((sum, issues) => sum + issues, 0);
  const gap = rowGap(malformed, hasValidRow || count > 0, partial);
  return { count, versions, gap, findingSources: [...sources.values()] };
}

function rowGap(malformed: boolean, hasUsableEvidence: boolean, partial: boolean) {
  if (malformed) return hasUsableEvidence ? "partial" : "malformed";
  return partial ? "partial" : undefined;
}

function readGuardDogReport(
  result: Pick<ExecResult, "stdout" | "stderr">,
  scope: GuardDogScope,
  waiver?: GuardDogWaiver,
): ScannerReport {
  const { stdout, stderr } = result;
  if (!stdout.trim()) return { count: 0, gap: "missing" };
  const entries = parseVerifyEntries(stdout);
  if (!entries) return { count: 0, gap: "malformed" };
  const { count, versions, gap, findingSources } = packageRows(entries, scope.ecosystem, waiver);
  const report = { count, findingSources };
  if (gap === "malformed") return { ...report, gap };
  if (scope.gap) {
    return {
      ...report,
      gap: scope.gap,
      note: "GuardDog could not verify the selected manifest format or dependency selectors",
    };
  }
  if (entries.length === 0 && scope.selectors.size > 0) {
    return {
      ...report,
      gap: "missing",
      note: "GuardDog returned no package results for a populated manifest",
    };
  }
  if (
    /^(?:ERROR|CRITICAL):/m.test(stderr) ||
    /^WARNING: Received keyboard interrupt/m.test(stderr)
  ) {
    return {
      ...report,
      gap: "partial",
      note: "GuardDog reported errors while resolving or scanning dependencies",
    };
  }
  if (gap === "partial") {
    return {
      ...report,
      gap: "partial",
      note: "GuardDog returned invalid package results or could not complete package rules",
    };
  }
  for (const [name, selectors] of scope.selectors) {
    const observed = versions.get(name);
    if (!observed || !coversSelectors(scope.ecosystem, observed, selectors)) {
      return {
        ...report,
        gap: "partial",
        note: "GuardDog did not verify all dependency selectors in the manifest",
      };
    }
  }
  if (versions.size !== scope.selectors.size) {
    return {
      ...report,
      gap: "partial",
      note: "GuardDog reported packages outside the selected manifest",
    };
  }
  return report;
}

export function classifyGuardDog(
  result: ExecResult,
  scope: GuardDogScope,
  manifestChanged = false,
  waiver?: GuardDogWaiver,
): SecurityCheckResult {
  const report = readGuardDogReport(result, scope, waiver);
  const { count } = report;
  const row: SecurityCheckResult =
    count > 0
      ? {
          ...GUARDDOG_CHECK,
          status: "fail",
          detail:
            count + " malware indicator(s). Inspect with guarddog " + scope.ecosystem + " verify",
          severity: "critical",
          hasFindings: true,
          ...(report.findingSources?.length && { findingSources: report.findingSources }),
        }
      : {
          ...GUARDDOG_CHECK,
          status: "pass",
          detail:
            scope.selectors.size > 0
              ? "no malware indicators (" + scope.selectors.size + " direct dependencies covered)"
              : scope.ecosystem === "npm"
                ? "no dependencies or devDependencies to scan"
                : "no requirements to scan",
        };
  // This invocation does not set --exit-non-zero-on-finding. Exit 1 only
  // means a missing target when GuardDog also emitted its specific diagnostic.
  const missingTarget =
    !result.stdout.trim() &&
    /^ERROR: Error while scanning\. Received unable to find file or directory (?:package\.json|requirements\.txt)\r?$/m.test(
      result.stderr,
    );
  const gap = scannerGap(report, result, missingTarget ? { noTarget: 1 } : {});
  const evidence = scannerEvidence(
    row,
    count,
    gap ??
      (manifestChanged
        ? { status: "partial", reason: "GuardDog manifest changed during the scan" }
        : undefined),
  );
  // Name the exceptions that applied or no longer apply, whatever the coverage.
  const excepted = waiver?.summary();
  return excepted ? { ...evidence, detail: evidence.detail + ". " + excepted } : evidence;
}
