import { realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";

import { scannerEvidence, scannerGap, type ScannerGap } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { sanitizeDisplayText } from "./display-text.js";
import { findOsvCheckManifests, hasOsvPackageInventory } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport, type OsvReport } from "./osv-report.js";
import { osvFinding } from "./osv-summary.js";
import {
  observeOsvCargoSources,
  readOsvProjectCargoCoverage,
} from "./scan-osv-project-cargo-coverage.js";
import { observeOsvGoSources, readOsvProjectGoCoverage } from "./scan-osv-project-go-coverage.js";
import {
  bindOsvProjectNpmSource,
  observeOsvNpmSources,
  readOsvProjectNpmCoverage,
  type OsvProjectNpmLines,
} from "./scan-osv-project-npm-coverage.js";
import {
  observeOsvRegistrySources,
  readOsvProjectRegistryCoverage,
} from "./scan-osv-project-registry-coverage.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const BASE = { category: "supply-chain", name: "osv-scanner (deps)" } as const;
const PROJECT_SOURCE_TYPES = new Set(["lockfile", "sbom", "git"]);
const deps = { resolve: resolveToolBin, exec: execFileNoThrow };

function pathKey(file: string): string {
  return process.platform === "win32" ? file.toLowerCase() : file;
}

function relativeSource(root: string, canonicalRoot: string, source: string): string | undefined {
  const path = resolve(root, source);
  for (const dir of [root, canonicalRoot]) {
    const local = relative(dir, path);
    if (local && !isAbsolute(local) && local !== ".." && !local.startsWith(`..${sep}`))
      return pathKey(local);
  }
  return undefined;
}

export async function checkOsvSourceScope(
  root: string,
  report: OsvReport,
  files: string[],
  incomplete: boolean,
): Promise<ScannerGap | undefined> {
  const canonicalRoot = await realpath(root).catch(() => root);
  const covered = new Set<string>();
  let unidentified = report.unidentifiedSource === true;
  for (const { path, type } of report.sources) {
    const local = relativeSource(root, canonicalRoot, path);
    if (!local || !PROJECT_SOURCE_TYPES.has(type)) unidentified = true;
    if (local && type === "lockfile") covered.add(local);
  }
  const missing = files.filter((file) => !covered.has(pathKey(file)));
  if (missing.length) {
    const names = missing.slice(0, 3).map(sanitizeDisplayText).join(", ");
    const omitted = missing.length > 3 ? ` (+${missing.length - 3} more)` : "";
    return {
      status: report.sources.length || report.count ? "partial" : "missing",
      reason: `OSV omitted dependency files: ${names}${omitted}`,
    };
  }
  if (incomplete)
    return { status: "partial", reason: "OSV dependency file inventory was incomplete" };
  if (unidentified)
    return { status: "partial", reason: "OSV did not identify all project sources" };
  if (!report.sources.length)
    return { status: "missing", reason: "OSV reported no project sources" };
  return undefined;
}

export function unverifiedOsvProjectFiles(
  report: OsvReport,
  plannedFiles: readonly string[] = [],
): ScannerGap | undefined {
  if (report.gap || report.unidentifiedSource) return undefined;
  const reported = report.sources.filter(({ type }) => type === "lockfile").map(({ path }) => path);
  const unverified = [...plannedFiles, ...reported].find((file) => !hasOsvPackageInventory(file));
  return unverified === undefined
    ? undefined
    : {
        status: "unsupported",
        reason:
          "OSV package inventory cannot be independently verified for " +
          sanitizeDisplayText(unverified),
      };
}

function osvInvocation(args: string[], legacy: boolean): string[] {
  const [command, subcommand] = args;
  const explicitMode = command === "scan" && (subcommand === "source" || subcommand === "image");
  const prefix = explicitMode && subcommand === "image" ? args.slice(0, 2) : [];
  // Flat source arguments work in both versions. A v1 parser treats "source" as a positional.
  const options = args.slice(explicitMode ? 2 : command === "scan" ? 1 : 0);
  const flags = [legacy ? "--experimental-all-packages" : "--all-packages"];
  if (options.includes("--offline")) flags.unshift(legacy ? "--experimental-offline" : "--offline");
  return [...prefix, ...flags, ...options.filter((arg) => arg !== "--offline")];
}

export async function runOsvSourceScan(
  args: string[],
  run: (args: string[]) => ReturnType<typeof execFileNoThrow>,
) {
  const result = await run(osvInvocation(args, false));
  if (result.ok || result.stdout.trimStart().startsWith("{")) return result;
  // OSV v1 used experimental names for both inventory output and offline mode.
  const rejected =
    /^(?:error: )?flag provided but not defined: --?(offline|all-packages)[ \t]*\r?$/im
      .exec(result.stderr)?.[1]
      ?.toLowerCase();
  if (rejected !== "all-packages" && !(rejected === "offline" && args.includes("--offline")))
    return result;
  return run(osvInvocation(args, true));
}

export async function checkOsvScanner(
  root: string,
  { resolve: findTool, exec } = deps,
  offline = false,
): Promise<SecurityCheckResult> {
  const [bin, { files, incomplete, npmFiles, pythonFiles }] = await Promise.all([
    findTool("osv-scanner"),
    findOsvCheckManifests(root),
  ]);
  const applicable = files.length > 0 || incomplete;
  if (!bin) {
    if (!applicable) return { ...BASE, status: "skip", detail: "no applicable manifests for OSV" };
    return scannerEvidence({ ...BASE, status: "warn", detail: "" }, 0, {
      status: "unavailable",
      reason: "osv-scanner is not installed",
      didNotStart: true,
    });
  }

  const sources = await planOsvCheckSources(root, files, npmFiles, pythonFiles, incomplete);
  const scanArgs = ["--format", "json", "-r", "."];
  if (offline) scanArgs.push("--offline");
  const result = await runOsvSourceScan(scanArgs, (args) =>
    exec(bin, args, { timeout: 120_000, cwd: root }),
  );
  const report = readOsvReport(result.stdout);
  const gap =
    scannerGap(report, result, OSV_EXITS) ??
    (await checkOsvSourceScope(root, report, files, incomplete));
  if (gap && !applicable && report.count === 0 && report.sources.length === 0)
    return {
      ...BASE,
      status: "skip",
      detail: "no applicable manifests for OSV",
      evidenceStatus: gap.status,
    };
  if (gap) return formatOsvCheck(report, gap);
  return formatOsvProjectCheck(report, sources);
}

async function planOsvCheckSources(
  root: string,
  files: string[],
  npmFiles: string[],
  pythonFiles: string[],
  incomplete: boolean,
) {
  if (incomplete) return undefined;
  const npm = npmFiles.length > 0 ? await observeOsvNpmSources(root, npmFiles) : undefined;
  return {
    npm,
    cargo: observeOsvCargoSources(root, files),
    go: observeOsvGoSources(root, files),
    registry: observeOsvRegistrySources(root, [...files, ...pythonFiles]),
  };
}

async function formatOsvProjectCheck(
  report: OsvReport,
  sources: Awaited<ReturnType<typeof planOsvCheckSources>>,
) {
  const coverage = await readOsvProjectNpmCoverage(sources?.npm, report, "reported");
  const inventoryGap =
    coverage.gap ??
    readOsvProjectCargoCoverage(sources?.cargo, report) ??
    readOsvProjectGoCoverage(sources?.go, report) ??
    readOsvProjectRegistryCoverage(sources?.registry, report, "reported") ??
    unverifiedOsvProjectFiles(report);
  return formatOsvCheck(report, inventoryGap, coverage.lines);
}

function formatOsvCheck(
  report: OsvReport,
  gap: ScannerGap | undefined,
  lines?: OsvProjectNpmLines,
): SecurityCheckResult {
  const row: SecurityCheckResult = report.count
    ? osvCheckFinding(report, lines)
    : { ...BASE, status: "pass", detail: "no known dependency vulnerabilities" };
  return scannerEvidence(row, report.count, gap);
}

function osvCheckFinding(report: OsvReport, lines: OsvProjectNpmLines | undefined) {
  if (!lines) return osvFinding(BASE.name, report);
  return osvFinding(BASE.name, report, (source, row) => {
    return row.source?.type === "lockfile" && !row.package?.reportedRevision
      ? bindOsvProjectNpmSource(source, lines)
      : source;
  });
}
