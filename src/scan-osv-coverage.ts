import { relative, resolve, sep } from "node:path";

import { findOsvManifests } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport } from "./osv-report.js";
import { checkOsvSourceScope, runOsvSourceScan } from "./osv-source-check.js";
import { observeOsvNpmSources, readOsvProjectNpmLines } from "./scan-osv-project-npm-coverage.js";
import { osvSbomComponentLines } from "./scan-osv-sbom-lines.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import {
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
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const report = readOsvReport(process.stdout);
  const evidence = await readCoverage(root, files, incomplete, process, report);
  if (evidence.status === "complete" && before) {
    const lines = await readOsvProjectNpmLines(before, report);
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
  if (!before)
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
  const bytes = file ? observedSbomBytes(expected, before) : undefined;
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const after = await sbomSnapshot(expected);
  const stableBytes = !bytes || observedSbomBytes(expected, before)?.equals(bytes);
  const report = readOsvReport(process.stdout);
  const evidence = readSbomCoverage(
    root,
    expected,
    before,
    stableBytes ? after : undefined,
    report,
  );
  if (evidence.status === "complete") {
    const lines = readSbomLines({ plannedPaths, file, bytes }, report);
    if (lines) evidence.osvSbomLines = lines;
  }
  return { ...process, evidence };
}

type ObservedSbom = {
  plannedPaths: ReadonlySet<string>;
  file: string | undefined;
  bytes: Buffer | undefined;
};

function readSbomLines(
  { plannedPaths, file, bytes }: ObservedSbom,
  report: ReturnType<typeof readOsvReport>,
) {
  if (!file || !bytes || report.count === 0 || report.gap) return undefined;
  const reportedFiles = new Set(
    report.sources.map(({ path }) => path).filter((path) => plannedPaths.has(sbomSpelling(path))),
  );
  if (reportedFiles.size === 0) return undefined;
  const components = osvSbomComponentLines(bytes);
  return components?.size ? { file, reportedFiles, components } : undefined;
}

/** Normalize separators without traversing path segments through a possible symlink. */
function sbomSpelling(path: string): string {
  return path.split(sep).join("/").replace(/^\.\//, "");
}

function readSbomCoverage(
  root: string,
  expected: string,
  before: SbomSnapshot,
  after: SbomSnapshot | undefined,
  report: ReturnType<typeof readOsvReport>,
): ScannerEvidence {
  if (!sameSbom(before, after))
    return {
      status: "partial",
      reportGap: "partial",
      reason: "OSV's planned SBOM could not be verified or changed during the scan",
    };
  if (!report.sources.length && !report.unidentifiedSource)
    return { status: "partial", reportGap: "missing", reason: "OSV did not report a scanned SBOM" };
  const matches = ({ type, path }: (typeof report.sources)[number]) =>
    type === "sbom" && [expected, before.path].includes(resolve(root, path));
  if (report.unidentifiedSource || !report.sources.every(matches))
    return {
      status: "partial",
      reportGap: "partial",
      reason: "OSV reported a source other than the planned SBOM",
    };
  return { status: "complete", fileCount: 1, targetFiles: [relative(root, expected)] };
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
