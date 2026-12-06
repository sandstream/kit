import { realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";

import { scannerEvidence, scannerGap, type ScannerGap } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { sanitizeDisplayText } from "./display-text.js";
import { findOsvManifests } from "./osv-manifests.js";
import { OSV_EXITS, readOsvReport, type OsvReport } from "./osv-report.js";
import { osvFinding } from "./osv-summary.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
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

/** The general error, with the last line osv-scanner wrote to stderr, which names the cause. */
function osvGeneralError(result: ExecResult, report: OsvReport): ScannerGap | undefined {
  if (result.ok || result.exitCode !== OSV_EXITS.generalError) return undefined;
  const lines = result.stderr.split(/\r?\n/).map((line) => line.trim());
  const said = lines.filter(Boolean).at(-1);
  const message = said ? `: ${sanitizeDisplayText(said).slice(0, 200)}` : "";
  return {
    status: report.sources.length || report.count ? "partial" : "unavailable",
    reason: `osv-scanner logged an error (exit 127, its general-error code)${message}`,
  };
}

function notInstalledReason(files: string[]): string {
  if (!files.length) return "osv-scanner is not installed";
  const names = files.slice(0, 3).map(sanitizeDisplayText).join(", ");
  const more = files.length > 3 ? ` (+${files.length - 3} more)` : "";
  return `osv-scanner is not installed, so no dependency-vulnerability check ran for ${names}${more}`;
}

export async function runOsvSourceScan(
  args: string[],
  run: (args: string[]) => ReturnType<typeof execFileNoThrow>,
) {
  const result = await run([...args, "--all-packages"]);
  // OSV v1 exposed the same output as an experimental flag.
  if (!result.ok && /flag provided but not defined: -all-packages\b/i.test(result.stderr))
    return run([...args, "--experimental-all-packages"]);
  return result;
}

export async function checkOsvScanner(
  root: string,
  { resolve: findTool, exec } = deps,
): Promise<SecurityCheckResult> {
  const [bin, { files, incomplete }] = await Promise.all([
    findTool("osv-scanner"),
    findOsvManifests(root),
  ]);
  const applicable = files.length > 0 || incomplete;
  if (!bin) {
    // A pnpm, yarn or bun lockfile has no other dependency-vulnerability check in kit, so a
    // missing osv-scanner is a gap there too, not "not applicable".
    const missing = await findOsvManifests(root, { jsLockfiles: true });
    if (!missing.files.length && !missing.incomplete)
      return { ...BASE, status: "skip", detail: "no applicable manifests for OSV" };
    return scannerEvidence({ ...BASE, status: "warn", detail: "" }, 0, {
      status: "unavailable",
      reason: notInstalledReason(missing.files),
      didNotStart: true,
    });
  }

  const result = await runOsvSourceScan(["--format", "json", "-r", "."], (args) =>
    exec(bin, args, { timeout: 120_000, cwd: root }),
  );
  const report = readOsvReport(result.stdout);
  const gap =
    osvGeneralError(result, report) ??
    scannerGap(report, result, OSV_EXITS) ??
    (await checkOsvSourceScope(root, report, files, incomplete));
  if (gap && !applicable && report.count === 0 && report.sources.length === 0)
    return {
      ...BASE,
      status: "skip",
      detail: "no applicable manifests for OSV",
      evidenceStatus: gap.status,
    };
  const row: SecurityCheckResult = report.count
    ? osvFinding(BASE.name, report)
    : { ...BASE, status: "pass", detail: "no known dependency vulnerabilities" };
  return scannerEvidence(row, report.count, gap);
}
