import { lstat, realpath } from "node:fs/promises";
import { relative, resolve } from "node:path";

import { findOsvManifests } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport } from "./osv-report.js";
import { checkOsvSourceScope, runOsvSourceScan } from "./osv-source-check.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import { sameIdentity } from "./utils/same-file.js";

type RunOsv = (args: string[], directory: string) => Promise<ExecResult>;

export async function runOsvWithCoverage(
  root: string,
  args: string[],
  run: RunOsv,
  excludeProviders: boolean,
): Promise<ScannerProcess> {
  const { files, incomplete } = await findOsvManifests(root, { excludeProviders, delegate: true });
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const report = readOsvReport(process.stdout);
  const evidence = await readCoverage(root, files, incomplete, process, report);
  return { ...process, evidence };
}

async function sbomSnapshot(file: string) {
  try {
    const stat = await lstat(file, { bigint: true });
    if (stat.isFile()) return { stat, path: await realpath(file) };
  } catch {
    return undefined;
  }
  return undefined;
}

type SbomSnapshot = NonNullable<Awaited<ReturnType<typeof sbomSnapshot>>>;

function sameSbom(before: SbomSnapshot, after: SbomSnapshot | undefined): boolean {
  return (
    !!after &&
    before.path === after.path &&
    sameIdentity(before.stat, after.stat) &&
    before.stat.size === after.stat.size &&
    before.stat.mtimeNs === after.stat.mtimeNs &&
    before.stat.ctimeNs === after.stat.ctimeNs
  );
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
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const after = await sbomSnapshot(expected);
  const evidence = readSbomCoverage(root, expected, before, after, readOsvReport(process.stdout));
  return { ...process, evidence };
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
