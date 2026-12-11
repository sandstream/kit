import { access, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep, win32 } from "node:path";
import {
  isOtherScannerFormat,
  scannerEvidence,
  scannerGap,
  scannerObject,
  scannerRecord,
  type ScannerGap,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import {
  reportedFindingLabels,
  validatedFindingFile,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import { execFileNoThrow, failedDetail, type ExecResult } from "./utils/execFileNoThrow.js";
import { redactSecrets } from "./utils/redactSecrets.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const PROBLEMATIC_LICENSES = ["GPL", "AGPL", "LGPL", "CPAL", "OSL", "EUPL"];
const BASE = { category: "supply-chain", name: "license check" } as const;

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
  invalid: string[];
}

const NO_ALLOWLIST: Allowlist = { rules: [], invalid: [] };

async function loadAllowlist(root: string): Promise<Allowlist> {
  let allow: Record<string, { license?: string; reason?: string }> | undefined;
  try {
    const { loadConfig } = await import("./config.js");
    allow = (await loadConfig(resolve(root, ".kit.toml"))).licenses?.allow;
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
  return { rules, invalid };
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
  accepted: string[];
  violations: string[];
  findingSources: FindingSource[];
}

type ProjectRoots = readonly [declared: string, physical: string];

function projectRelativePath(root: string, file: string): string | undefined {
  const local = relative(root, file);
  return local && local !== ".." && !local.startsWith(".." + sep) && !isAbsolute(local)
    ? local.split(sep).join("/")
    : undefined;
}

function licenseFile([declared, physical]: ProjectRoots, file: string | undefined) {
  if (file === undefined) return undefined;
  if (isAbsolute(file)) {
    return projectRelativePath(declared, file) ?? projectRelativePath(physical, file);
  }
  const portable = file.replaceAll("\\", "/");
  if (win32.isAbsolute(portable) || /^[a-z]:/i.test(portable) || portable.includes("://"))
    return undefined;
  return projectRelativePath(declared, resolve(declared, portable));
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
  roots: ProjectRoots,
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
  const file = validatedFindingFile(finding.file);
  if (finding.file !== undefined && file === undefined) report.gap = "partial";
  report.findingSources.push(licenseFinding(pkg, license, licenseFile(roots, file)));
}

function readReport(roots: ProjectRoots, stdout: string, rules: AllowRule[]): LicenseReport {
  const report: LicenseReport = { count: 0, accepted: [], violations: [], findingSources: [] };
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
    const values = Array.isArray(info.licenses) ? [...new Set(info.licenses)] : [info.licenses];
    if (values.length === 0) report.gap = "partial";
    for (const value of values) {
      const license = validatedFindingLabel(value);
      if (!license?.trim() || license.trim().toUpperCase() === "UNKNOWN") {
        report.gap = "partial";
        continue;
      }
      recordLicense(roots, { pkg, license, file: info.licenseFile }, rules, report);
    }
  }
  if (report.gap) report.note = "scanner output is not a valid license report for every package";
  return report;
}

function licenseVerdict(report: LicenseReport, invalidRules: string[]): SecurityCheckResult {
  const { violations, accepted } = report;
  const notes: string[] = [];
  if (accepted.length) notes.push(`${accepted.length} accepted: ${listed(accepted)}`);
  if (invalidRules.length) {
    notes.push(
      `ignored [licenses.allow] entries with no reason or license: ${listed(invalidRules)}`,
    );
  }
  const suffix = notes.length ? ` (${notes.join("; ")})` : "";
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
  const detail = `no problematic licenses found${suffix}`;
  if (invalidRules.length === 0) return { ...BASE, status: "pass", detail };
  return {
    ...BASE,
    status: "warn",
    detail,
    severity: "low",
    suggestion: "Give each [licenses.allow] entry in .kit.toml both a license and a reason.",
  };
}

/** Report license findings separately from a missing scanner or an incomplete scan. */
export async function checkLicenses(
  root: string,
  tools = { resolveToolBin, execFileNoThrow },
): Promise<SecurityCheckResult> {
  try {
    await access(resolve(root, "package.json"));
  } catch {
    return { ...BASE, status: "skip", detail: "no package.json found" };
  }
  const bin = await tools.resolveToolBin("license-checker");
  if (!bin) return unavailable();
  const declaredRoot = resolve(root);
  const physicalRoot = await realpath(declaredRoot).catch(() => declaredRoot);
  const result = await tools.execFileNoThrow(bin, ["--json", "--production"], {
    timeout: 120_000,
    cwd: root,
  });
  const allowlist = await loadAllowlist(root);
  const report = readReport([declaredRoot, physicalRoot], result.stdout, allowlist.rules);
  const gap = scannerGap(report, result);
  if (gap && !result.ok && report.count === 0) return failure(result, gap);
  return scannerEvidence(licenseVerdict(report, allowlist.invalid), report.count, gap);
}
