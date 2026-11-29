import { relative, resolve, sep } from "node:path";

import { findOsvManifests } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport } from "./osv-report.js";
import {
  checkOsvSourceScope,
  runOsvSourceScan,
  unverifiedOsvProjectFiles,
} from "./osv-source-check.js";
import {
  observeOsvCargoSources,
  readOsvProjectCargoCoverage,
} from "./scan-osv-project-cargo-coverage.js";
import { observeOsvGoSources, readOsvProjectGoCoverage } from "./scan-osv-project-go-coverage.js";
import {
  observeOsvNpmSources,
  readOsvProjectNpmCoverage,
} from "./scan-osv-project-npm-coverage.js";
import {
  observeOsvRegistrySources,
  readOsvProjectRegistryCoverage,
} from "./scan-osv-project-registry-coverage.js";
import {
  matchesOsvSbomPackages,
  observeOsvSbomComponents,
  osvSbomComponentLines,
} from "./scan-osv-sbom-lines.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import {
  MAX_CYCLONEDX_SBOM_BYTES,
  matchesSbomFile,
  observedSbomBytes,
  sameSbom,
  sbomFileLabel,
  sbomSnapshot,
  type SbomSnapshot,
} from "./scan-sbom-source.js";

type RunOsv = (args: string[], directory: string) => Promise<ExecResult>;

export async function runOsvWithCoverage(
  root: string,
  args: string[],
  run: RunOsv,
  excludeProviders: boolean,
): Promise<ScannerProcess> {
  const { files, incomplete } = await findOsvManifests(root, { excludeProviders, delegate: true });
  const before = incomplete ? undefined : await observeOsvNpmSources(root, files);
  const cargo = incomplete ? undefined : observeOsvCargoSources(root, files);
  const go = incomplete ? undefined : observeOsvGoSources(root, files);
  const registry = incomplete ? undefined : observeOsvRegistrySources(root, files);
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const report = readOsvReport(process.stdout);
  const evidence = await readCoverage(root, files, incomplete, process, report);
  if (evidence.status === "complete") {
    const { gap: npmGap, lines } = await readOsvProjectNpmCoverage(before, report, "planned");
    const gap =
      npmGap ??
      readOsvProjectCargoCoverage(cargo, report) ??
      readOsvProjectGoCoverage(go, report) ??
      readOsvProjectRegistryCoverage(registry, report) ??
      unverifiedOsvProjectFiles(report, files);
    if (gap) {
      return {
        ...process,
        evidence: {
          status: "partial",
          reportGap: gap.status === "unavailable" ? "partial" : gap.status,
          reason: gap.reason,
          osvProjectNpmLines: lines,
        },
      };
    }
    if (lines) evidence.osvProjectNpmLines = lines;
  }
  return { ...process, evidence };
}

export async function runOsvSbomWithCoverage(
  root: string,
  args: string[],
  run: RunOsv,
): Promise<ScannerProcess> {
  const flag = args.indexOf("-L");
  const input = flag === -1 ? "" : (args[flag + 1] ?? "");
  const expected = resolve(root, input);
  const before = input ? await sbomSnapshot(expected) : undefined;
  if (!before || !matchesSbomFile(root, expected, before, input))
    return {
      ok: false,
      stdout: "",
      stderr: "OSV could not open the planned SBOM",
      evidence: {
        status: "partial",
        reportGap: "missing",
        reason: "OSV could not open the planned SBOM",
      },
    };
  const plannedPaths = new Set([expected, before.path, relative(root, expected)].map(sbomSpelling));
  const file = plannedPaths.has(sbomSpelling(input))
    ? sbomFileLabel(root, expected, before)
    : undefined;
  const bytes = observedSbomBytes(expected, before, MAX_CYCLONEDX_SBOM_BYTES);
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const after = await sbomSnapshot(expected);
  const report = readOsvReport(process.stdout);
  const scopeGap = readSbomScopeGap(root, expected, before, after, report);
  if (scopeGap) return { ...process, evidence: scopeGap };
  if (!bytes || !observedSbomBytes(expected, before, MAX_CYCLONEDX_SBOM_BYTES)?.equals(bytes))
    return { ...process, evidence: unreadableSbom };
  const inventory = observeOsvSbomComponents(bytes);
  const evidence = readSbomInventoryCoverage(relative(root, expected), inventory, report);
  const lines = inventory && readSbomLines({ plannedPaths, file, bytes }, report, inventory.paths);
  if (lines) evidence.osvSbomLines = lines;
  return { ...process, evidence };
}

type SbomEvidence = Exclude<ScannerEvidence, { status: "not-applicable" }>;
type SbomGap = Extract<SbomEvidence, { status: "partial" }>;

const unreadableSbom: SbomGap = {
  status: "partial",
  reportGap: "partial",
  reason: "OSV's planned SBOM could not be verified or changed during the scan",
};

function readSbomInventoryCoverage(
  target: string,
  inventory: ReturnType<typeof observeOsvSbomComponents>,
  report: ReturnType<typeof readOsvReport>,
): SbomEvidence {
  if (!inventory)
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "The planned SBOM does not provide an unambiguous CycloneDX component inventory",
    };
  if (inventory.unsupported)
    return {
      status: "partial",
      reportGap: "unsupported",
      reason: "The planned SBOM contains components without a supported versioned package identity",
    };
  if (report.gap)
    return {
      status: "partial",
      reportGap: report.gap === "unavailable" ? "partial" : report.gap,
      reason: "OSV did not return a complete package report for the planned SBOM",
    };
  if (!matchesOsvSbomPackages(inventory.required, report.inventory))
    return {
      status: "partial",
      reportGap: "partial",
      reason: "OSV's package inventory does not match the planned SBOM components",
    };
  return { status: "complete", fileCount: 1, targetFiles: [target] };
}

type ObservedSbom = {
  plannedPaths: ReadonlySet<string>;
  file: string | undefined;
  bytes: Buffer | undefined;
};

function readSbomLines(
  { plannedPaths, file, bytes }: ObservedSbom,
  report: ReturnType<typeof readOsvReport>,
  paths: NonNullable<ReturnType<typeof observeOsvSbomComponents>>["paths"],
) {
  if (!file || !bytes || report.count === 0 || report.gap) return undefined;
  const reportedFiles = new Set(
    report.sources.map(({ path }) => path).filter((path) => plannedPaths.has(sbomSpelling(path))),
  );
  if (reportedFiles.size === 0) return undefined;
  const components = osvSbomComponentLines(bytes, paths);
  return components?.size ? { file, reportedFiles, components } : undefined;
}

/** Normalize separators without traversing path segments through a possible symlink. */
function sbomSpelling(path: string): string {
  return path.split(sep).join("/").replace(/^\.\//, "");
}

function readSbomScopeGap(
  root: string,
  expected: string,
  before: SbomSnapshot,
  after: SbomSnapshot | undefined,
  report: ReturnType<typeof readOsvReport>,
): SbomGap | undefined {
  if (!sameSbom(before, after)) return unreadableSbom;
  if (!report.sources.length && !report.unidentifiedSource)
    return { status: "partial", reportGap: "missing", reason: "OSV did not report a scanned SBOM" };
  const matches = ({ type, path }: (typeof report.sources)[number]) =>
    type === "sbom" && matchesSbomFile(root, expected, before, path);
  if (report.unidentifiedSource || !report.sources.every(matches))
    return {
      status: "partial",
      reportGap: "partial",
      reason: "OSV reported a source other than the planned SBOM",
    };
  return undefined;
}

async function readCoverage(
  root: string,
  files: string[],
  incomplete: boolean,
  process: ExecResult,
  report: ReturnType<typeof readOsvReport>,
): Promise<ScannerEvidence> {
  if (process.exitCode === OSV_EXITS.noTarget && !process.stdout.trim()) {
    if (!files.length && !incomplete)
      return { status: "not-applicable", reason: "OSV found no project dependency sources" };
    return {
      status: "partial",
      reportGap: "missing",
      reason: "OSV found no sources but the project dependency inventory is not empty or complete",
    };
  }
  const gap = await checkOsvSourceScope(root, report, files, incomplete);
  return gap
    ? {
        status: "partial",
        reportGap: gap.status === "missing" ? "missing" : "partial",
        reason: gap.reason,
      }
    : { status: "complete" };
}
