import { access } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { parse } from "smol-toml";
import {
  isOtherScannerFormat,
  scannerEvidence,
  scannerGap,
  scannerObject,
  scannerRecord,
  type ScannerGap,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { readLicenseInventory, type LicenseInventory } from "./license-installed-inventory.js";
import {
  reportedFindingLabels,
  reportedPositionOrLabels,
  validatedFindingFile,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import { tomlDeclarationLines } from "./toml-declaration-lines.js";
import { execFileNoThrow, failedDetail, type ExecResult } from "./utils/execFileNoThrow.js";
import { redactSecrets } from "./utils/redactSecrets.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const PROBLEMATIC_LICENSES = ["GPL", "AGPL", "LGPL", "CPAL", "OSL", "EUPL"];
const BASE = { category: "supply-chain", name: "license check" } as const;
const CONFIG = ".kit.toml";

function unavailable(): SecurityCheckResult {
  return {
    ...BASE,
    status: "warn",
    detail: "license-checker not installed or not executable",
    severity: "low",
    suggestion: "Install license-checker through a triaged tool declaration, then re-run",
    didNotRun: true,
    evidenceStatus: "unavailable",
  };
}

function failureReason(result: ExecResult): string {
  const lines = `${result.stderr}\n${result.stdout}`.split(/\r?\n/).map((line) => line.trim());
  const diagnostic = lines.find(
    (line) =>
      /^(?:npm\s+)?(?:error|err!?|fatal)\b/i.test(line) ||
      /^(?:[A-Za-z]+Error(?:\s+\[[A-Z_]+\])?:|E[A-Z][A-Z0-9_]+\b|permission denied\b)/.test(line),
  );
  const fallback = lines.find((line) => line && !/^(?:npm\s+)?warn(?:ing)?\b/i.test(line));
  return redactSecrets(diagnostic ?? fallback ?? lines.find(Boolean) ?? "").slice(0, 200);
}

function failure(result: ExecResult, gap: ScannerGap): SecurityCheckResult {
  const reason = failureReason(result);
  const detail = `license check failed (exit ${result.exitCode})${reason ? `: ${reason}` : ""}`;
  return {
    ...scannerEvidence(
      {
        ...BASE,
        status: "warn",
        detail: "",
        suggestion:
          "Run license-checker --json --production in the project and correct the reported error.",
      },
      0,
      { ...gap, reason: failedDetail(detail, result) },
    ),
    severity: "low",
  };
}

/** One `[licenses.allow]` entry that has both a license and a reason. */
interface AllowRule {
  pattern: string;
  license: string;
}

interface Allowlist {
  rules: AllowRule[];
  /** Entries that miss a license or a reason. They are reported, never applied. */
  invalid: { pattern: string; source: FindingSource }[];
}

const NO_ALLOWLIST: Allowlist = { rules: [], invalid: [] };

async function loadAllowlist(root: string): Promise<Allowlist> {
  let allow: Record<string, { license?: string; reason?: string }> | undefined;
  let content: string | undefined;
  try {
    const { loadConfig } = await import("./config.js");
    const config = await loadConfig(resolve(root, CONFIG), undefined, (text) => {
      content = text;
    });
    allow = config.licenses?.allow;
  } catch {
    return NO_ALLOWLIST; // no .kit.toml, or one that other checks already report
  }
  if (!allow) return NO_ALLOWLIST;
  const rules: AllowRule[] = [];
  const invalid: string[] = [];
  for (const [pattern, entry] of Object.entries(allow)) {
    const license = entry.license?.trim();
    if (license && entry.reason?.trim()) rules.push({ pattern, license });
    else invalid.push(pattern);
  }
  const lines =
    invalid.length && content !== undefined
      ? tomlDeclarationLines(content, parse(content), ["licenses", "allow"])
      : undefined;
  return {
    rules,
    invalid: invalid.map((pattern) => ({
      pattern,
      source: {
        severity: "low",
        evidence: reportedPositionOrLabels(
          CONFIG,
          lines?.get(pattern) ?? undefined,
          "license-allow-entry-incomplete",
        ),
      },
    })),
  };
}

/** Package name from a license-checker key such as `@scope/name@1.2.3`. */
function packageName(key: string): string {
  const at = key.lastIndexOf("@");
  return at > 0 ? key.slice(0, at) : key;
}

function isAllowed(key: string, license: string, rules: AllowRule[]): boolean {
  const name = packageName(key);
  return rules.some(
    (rule) =>
      rule.license === license &&
      (rule.pattern.endsWith("*")
        ? name.startsWith(rule.pattern.slice(0, -1))
        : name === rule.pattern),
  );
}

function listed(items: string[]): string {
  const remainder = items.length > 3 ? ` +${items.length - 3} more` : "";
  return `${items.slice(0, 3).join(", ")}${remainder}`;
}

interface LicenseReport extends ScannerReport {
  packages: Map<string, string | undefined>;
  accepted: string[];
  violations: string[];
  findingSources: FindingSource[];
}

function licenseFile(root: string, raw: unknown): string | undefined {
  const file = validatedFindingFile(raw);
  if (file === undefined || !isAbsolute(file)) return file;
  const local = relative(root, file);
  return local && local !== ".." && !local.startsWith(".." + sep) && !isAbsolute(local)
    ? validatedFindingFile(local.split(sep).join("/"))
    : file;
}

type ReportedLicense = { pkg: string; license: string; file: unknown };

function licenseFinding(pkg: string, license: string, file: string | undefined): FindingSource {
  const name = packageName(pkg);
  const version = pkg.slice(name.length + 1);
  return {
    severity: "medium",
    package: { ecosystem: "npm", name, ...(version && { version }) },
    evidence: reportedFindingLabels(file, license),
  };
}

function recordLicense(
  root: string,
  finding: ReportedLicense,
  rules: AllowRule[],
  report: LicenseReport,
): void {
  const { pkg, license } = finding;
  const upper = license.toUpperCase();
  if (!PROBLEMATIC_LICENSES.some((name) => upper.includes(name))) return;
  if (isAllowed(pkg, license, rules)) {
    report.accepted.push(pkg);
    return;
  }
  report.count++;
  report.violations.push(`${pkg} (${license})`);
  const file = licenseFile(root, finding.file);
  if (finding.file !== undefined && file === undefined) report.gap = "partial";
  report.findingSources.push(licenseFinding(pkg, license, file));
}

function readReport(root: string, stdout: string, rules: AllowRule[]): LicenseReport {
  const report: LicenseReport = {
    count: 0,
    packages: new Map(),
    accepted: [],
    violations: [],
    findingSources: [],
  };
  if (!stdout.trim()) return { ...report, gap: "missing" };
  const packages = scannerObject(stdout);
  if (!packages)
    return { ...report, gap: "malformed", note: "scanner output is not a valid license report" };
  if (isOtherScannerFormat(packages)) return { ...report, gap: "unsupported" };
  if (Object.keys(packages).length === 0) return { ...report, gap: "missing" };

  for (const [pkg, info] of Object.entries(packages)) {
    if (!validatedFindingLabel(pkg) || !scannerRecord(info)) {
      report.gap = "partial";
      continue;
    }
    report.packages.set(pkg, validatedFindingFile(info.path));
    const values = Array.isArray(info.licenses) ? [...new Set(info.licenses)] : [info.licenses];
    if (values.length === 0) report.gap = "partial";
    for (const value of values) {
      const license = validatedFindingLabel(value);
      if (!license?.trim() || license.trim().toUpperCase() === "UNKNOWN") {
        report.gap = "partial";
        continue;
      }
      recordLicense(root, { pkg, license, file: info.licenseFile }, rules, report);
    }
  }
  if (report.gap) report.note = "scanner output is not a valid license report for every package";
  return report;
}

function compareInventory(
  root: string,
  before: LicenseInventory,
  reported: ReadonlyMap<string, string | undefined>,
): ScannerGap | undefined {
  if (before.gap)
    return {
      status: before.gap,
      reason: "Kit could not verify the installed production inventory",
    };
  const after = readLicenseInventory(root);
  if (after.gap || before.observation !== after.observation)
    return {
      status: "partial",
      reason: "The installed production inventory changed during the scan",
    };

  let covered = 0;
  let extra = 0;
  for (const [id, path] of reported) {
    const expected = before.paths.get(id);
    if (expected === undefined) extra++;
    else if (path && isAbsolute(path) && relative(expected, path) === "") covered++;
  }
  if (covered === before.paths.size && extra === 0) return;
  return {
    status: "partial",
    reason: `The license report verifies ${covered} of ${before.paths.size} installed production package identities and paths${extra ? ` and reports ${extra} outside the inventory` : ""}`,
  };
}

function licenseVerdict(report: LicenseReport): SecurityCheckResult {
  const { violations, accepted } = report;
  const suffix = accepted.length ? ` (${accepted.length} accepted: ${listed(accepted)})` : "";
  if (report.count > 0) {
    return {
      ...BASE,
      status: "warn",
      detail: `${report.count} copyleft license(s): ${listed(violations)}${suffix}`,
      severity: "medium",
      suggestion:
        'If the use is acceptable, add it under [licenses.allow] in .kit.toml: "<package or prefix*>" = { license = "<exact license>", reason = "<why>" }.',
      hasFindings: true,
      findingSources: report.findingSources,
    };
  }
  return { ...BASE, status: "pass", detail: `no problematic licenses found${suffix}` };
}

function withAllowlistIssues(
  row: SecurityCheckResult,
  invalid: Allowlist["invalid"],
): SecurityCheckResult {
  if (invalid.length === 0) return row;
  const patterns = invalid.map(({ pattern }) => validatedFindingLabel(pattern) ?? "(invalid key)");
  const detail = `ignored [licenses.allow] entries with no reason or license: ${listed(patterns)}`;
  const findingSources = [...(row.findingSources ?? []), ...invalid.map(({ source }) => source)];
  const located = findingSources.filter(({ evidence }) => evidence.status === "located").length;
  return {
    ...row,
    status: row.status === "pass" ? "warn" : row.status,
    detail: `${row.detail} (${detail})`,
    severity: row.severity ?? "low",
    suggestion:
      row.suggestion ??
      "Give each [licenses.allow] entry in .kit.toml both a license and a reason.",
    evidenceStatus: row.evidenceStatus === "complete-empty" ? "complete" : row.evidenceStatus,
    hasFindings: true,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: findingSources.length - located,
    findingSources,
  };
}

/** Report license findings separately from a missing scanner or an incomplete scan. */
export async function checkLicenses(
  root: string,
  tools = { resolveToolBin, execFileNoThrow },
): Promise<SecurityCheckResult> {
  try {
    await access(resolve(root, "package.json"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT")
      return { ...BASE, status: "skip", detail: "no package.json found" };
  }
  const bin = await tools.resolveToolBin("license-checker");
  if (!bin) return withAllowlistIssues(unavailable(), (await loadAllowlist(root)).invalid);
  const inventory = readLicenseInventory(root);
  const result = await tools.execFileNoThrow(bin, ["--json", "--production"], {
    timeout: 120_000,
    cwd: root,
  });
  const allowlist = await loadAllowlist(root);
  const report = readReport(root, result.stdout, allowlist.rules);
  const gap = scannerGap(report, result) ?? compareInventory(root, inventory, report.packages);
  const row =
    gap && !result.ok && report.count === 0
      ? failure(result, gap)
      : scannerEvidence(licenseVerdict(report), report.count, gap);
  return withAllowlistIssues(row, allowlist.invalid);
}
