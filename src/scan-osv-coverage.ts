import { findOsvManifests } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport } from "./osv-report.js";
import { checkOsvSourceScope, runOsvSourceScan } from "./osv-source-check.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

export async function runOsvWithCoverage(
  root: string,
  args: string[],
  run: (args: string[], directory: string) => Promise<ExecResult>,
  excludeProviders: boolean,
): Promise<ScannerProcess> {
  const { files, incomplete } = await findOsvManifests(root, { excludeProviders, delegate: true });
  const process = await runOsvSourceScan(args, (argv) => run(argv, root));
  const report = readOsvReport(process.stdout);
  const evidence = await readCoverage(root, files, incomplete, process, report);
  return { ...process, evidence };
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
