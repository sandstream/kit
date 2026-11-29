import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { hasConfiguredMisePipxTools, inventoryMisePipxTools } from "./check-mise-pipx-inventory.js";
import { scannerEvidence, scannerGap, type ScannerGap } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import type { ToolConfig } from "./config.js";
import { OSV_EXITS, readOsvReport, type OsvPackage, type OsvReport } from "./osv-report.js";
import { runOsvSourceScan } from "./osv-source-check.js";
import { osvFinding } from "./osv-summary.js";
import { toCycloneDX } from "./sbom.js";
import { observedSbomBytes, sbomSnapshot } from "./scan-sbom-source.js";
import { airGapView } from "./triage-cooling.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const BASE = { category: "supply-chain", name: "mise Python tool advisories" } as const;
const SBOM = "bom.json";
const SCAN_ARGS = ["--format", "json", "-L", SBOM];
const PYPI_NAME = /^[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*$/u;
const INCOMPLETE_RETRIEVAL = /^error when retrieving vulns:/mu;

type Distribution = ReturnType<typeof inventoryMisePipxTools>[number];
type Scope = ReadonlyMap<string, Distribution>;
type Source = NonNullable<OsvPackage["source"]>;

interface AdvisoryDeps {
  roots: Parameters<typeof inventoryMisePipxTools>[1];
  platform: string;
  resolve: typeof resolveToolBin;
  exec: typeof execFileNoThrow;
  airGap: typeof airGapView;
}

function defaults(): AdvisoryDeps {
  return {
    roots: { home: process.env.HOME || homedir(), env: process.env },
    platform: process.platform,
    resolve: resolveToolBin,
    exec: execFileNoThrow,
    airGap: airGapView,
  };
}

function packageKey(name: string, version: string): string {
  return JSON.stringify([name.toLowerCase().replace(/[-_.]+/gu, "-"), version]);
}

function reportedKey(pkg: OsvPackage["package"]): string | undefined {
  if (pkg?.ecosystem !== "PyPI" || !pkg.version || pkg.reportedRevision) return undefined;
  if (!PYPI_NAME.test(pkg.name)) return undefined;
  return packageKey(pkg.name, pkg.version);
}

function matchesSource(source: Source, file: string): boolean {
  return source.type === "sbom" && [SBOM, "./" + SBOM, file].includes(source.path);
}

function reportScopeGap(report: OsvReport, scope: Scope, file: string): ScannerGap | undefined {
  if (report.sources.length === 0 && !report.unidentifiedSource)
    return { status: "missing", reason: "OSV did not report the mise Python tool SBOM" };
  if (
    report.unidentifiedSource ||
    report.sources.length !== 1 ||
    !matchesSource(report.sources[0], file)
  ) {
    return { status: "partial", reason: "OSV did not identify only the mise Python tool SBOM" };
  }
  const seen = new Set(report.inventory.map(reportedKey));
  if (
    seen.size !== scope.size ||
    seen.size !== report.inventory.length ||
    [...seen].some((key) => key === undefined || !scope.has(key))
  ) {
    return { status: "partial", reason: "OSV did not report the exact installed PyPI versions" };
  }
  return undefined;
}

function scopedFindings(report: OsvReport, scope: Scope, file: string): OsvReport {
  const packages: OsvPackage[] = [];
  let count = 0;
  for (const item of report.packages) {
    if (!item.source || !matchesSource(item.source, file)) continue;
    const key = reportedKey(item.package);
    const pkg = key === undefined ? undefined : scope.get(key);
    if (!pkg) continue;
    // The generated SBOM is removed. It is not a persistent project source.
    packages.push({
      ...item,
      source: undefined,
      package: { ecosystem: "PyPI", name: pkg.name, version: pkg.version },
    });
    count += item.vulnerabilities.length;
  }
  return { ...report, count, packages };
}

function unavailable(reason: string): ScannerGap {
  return { status: "unavailable", reason, didNotStart: true };
}

function noEvidence(gap: ScannerGap): SecurityCheckResult {
  return scannerEvidence({ ...BASE, status: "warn", detail: "" }, 0, gap);
}

function judge(
  scope: Scope,
  file: string,
  process: ExecResult,
  inputUnchanged: boolean,
  inventoryGap: ScannerGap | undefined,
): SecurityCheckResult {
  const report = readOsvReport(process.stdout);
  const findings = scopedFindings(report, scope, file);
  const inputGap: ScannerGap | undefined = inputUnchanged
    ? undefined
    : { status: "partial", reason: "the mise Python tool SBOM changed during the scan" };
  // OSV-Scanner can exit with findings after printing an incomplete lookup error.
  const retrievalGap: ScannerGap | undefined = INCOMPLETE_RETRIEVAL.test(process.stderr)
    ? { status: "partial", reason: "OSV did not retrieve all advisories" }
    : undefined;
  const gap =
    scannerGap(report, process, OSV_EXITS) ??
    retrievalGap ??
    inputGap ??
    inventoryGap ??
    reportScopeGap(report, scope, file);
  if (findings.count === 0)
    return scannerEvidence(
      {
        ...BASE,
        status: "pass",
        detail: `${scope.size} installed Python tool version(s), no known advisory`,
      },
      0,
      gap,
    );
  const result = osvFinding(BASE.name, findings);
  result.hasFindings = true;
  result.detail = result.detail.replace(/ -run: osv-scanner -r \.$/u, "");
  return scannerEvidence(result, findings.count, gap);
}

async function scanDirectory(
  directory: string,
  scope: Scope,
  bin: string,
  exec: AdvisoryDeps["exec"],
  inventoryGap: ScannerGap | undefined,
): Promise<SecurityCheckResult> {
  const cwd = realpathSync(directory);
  const file = join(cwd, SBOM);
  const bytes = Buffer.from(
    JSON.stringify(
      toCycloneDX(
        [...scope.values()].map(({ name, version }) => ({
          name,
          version,
          purl: `pkg:pypi/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
        })),
      ),
    ),
  );
  writeFileSync(file, bytes, { flag: "wx", mode: 0o600 });
  const before = await sbomSnapshot(file);
  if (!before || !observedSbomBytes(file, before)?.equals(bytes))
    return noEvidence(unavailable("the mise Python tool SBOM could not be verified"));
  const process = await runOsvSourceScan(SCAN_ARGS, (args) =>
    exec(bin, args, { cwd, timeout: 120_000, maxBuffer: 8 * 1024 * 1024 }),
  );
  const unchanged = observedSbomBytes(file, before)?.equals(bytes) === true;
  return judge(scope, file, process, unchanged, inventoryGap);
}

async function scan(
  scope: Scope,
  bin: string,
  exec: AdvisoryDeps["exec"],
  inventoryGap: ScannerGap | undefined,
): Promise<SecurityCheckResult> {
  let directory: string | undefined;
  let row: SecurityCheckResult;
  try {
    directory = mkdtempSync(join(tmpdir(), "kit-mise-pipx-"));
    row = await scanDirectory(directory, scope, bin, exec, inventoryGap);
  } catch {
    row = noEvidence(unavailable("the mise Python tool advisory check could not run"));
  }
  try {
    if (directory) rmSync(directory, { recursive: true, force: true, maxRetries: 3 });
  } catch {
    return {
      ...row,
      status: "warn",
      evidenceStatus: "partial",
      didNotRun: true,
      scanIncomplete: true,
      detail: row.detail + ". Could not remove the temporary mise Python tool SBOM",
    };
  }
  return row;
}

/** Check the configured top-level Python distributions without running pipx or installing tools. */
export async function checkMisePipxAdvisories(
  root: string,
  tools: ToolConfig | undefined,
  inheritedAirGap = false,
  d: AdvisoryDeps = defaults(),
): Promise<SecurityCheckResult[]> {
  if (!hasConfiguredMisePipxTools(tools)) return [];
  if (d.platform === "win32")
    return [
      noEvidence({
        status: "unsupported",
        reason: "mise pipx inventory is not supported on Windows",
        didNotStart: true,
      }),
    ];
  let inventoryGap: ScannerGap | undefined;
  const packages = inventoryMisePipxTools(tools, d.roots, (gap) => {
    inventoryGap = gap;
  });
  if (packages.length === 0)
    return [
      noEvidence(
        inventoryGap ?? {
          status: "missing",
          reason: "no configured mise Python packages were observed",
          didNotStart: true,
        },
      ),
    ];
  if (inheritedAirGap || (await d.airGap(root)).enabled)
    return [
      noEvidence(unavailable("air-gap is on, so mise Python tool advisories are not queried")),
    ];
  const bin = await d.resolve("osv-scanner");
  if (!bin) return [noEvidence(unavailable("osv-scanner is not installed"))];
  const scope = new Map(packages.map((item) => [packageKey(item.name, item.version), item]));
  return [await scan(scope, bin, d.exec, inventoryGap)];
}
