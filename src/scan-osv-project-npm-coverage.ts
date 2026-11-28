import { realpath } from "node:fs/promises";
import { resolve, sep } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import type { OsvReport } from "./osv-report.js";
import { validatedFindingFile, type FindingSource } from "./reported-source-evidence.js";
import {
  observePlannedNpmLockfiles,
  readObservedNpmLockfile,
  type NpmLockObservation,
} from "./scan-npm-lock-observation.js";
import { osvNpmLockLines } from "./scan-osv-npm-lock-lines.js";
import { bindOsvFindingSource, locateOsvSourceLine } from "./scan-osv-sbom-lines.js";

type OsvNpmSourcePlan = {
  root: string;
  physicalRoot: string;
  locks: ReadonlyMap<string, NpmLockObservation>;
};
type NpmSourceFile = { file: string; lines: ReadonlyMap<string, number> };
export type OsvProjectNpmLines = ReadonlyMap<string, NpmSourceFile>;

export async function observeOsvNpmSources(
  root: string,
  files: readonly string[],
): Promise<OsvNpmSourcePlan | undefined> {
  const physicalRoot = await realpath(root).catch(() => undefined);
  if (!physicalRoot) return undefined;
  const locks = observePlannedNpmLockfiles(physicalRoot, files);
  return locks.size ? { root: resolve(root), physicalRoot, locks } : undefined;
}

function sourceSpelling(file: string): string {
  return file.split(sep).join("/").replace(/^\.\//, "");
}

function plannedSpellings({ root, physicalRoot, locks }: OsvNpmSourcePlan) {
  const paths = new Map<string, string>();
  for (const file of locks.keys()) {
    for (const name of [file, resolve(root, file), resolve(physicalRoot, file)]) {
      paths.set(sourceSpelling(name), file);
    }
  }
  return paths;
}

function reportedLockPaths(report: OsvReport): Set<string> {
  const differentTypes = new Set(
    report.sources.filter(({ type }) => type !== "lockfile").map(({ path }) => path),
  );
  const paths = new Set<string>();
  for (const { source, package: pkg } of report.packages) {
    if (source?.type === "lockfile" && pkg?.ecosystem === "npm" && pkg.version) {
      if (!differentTypes.has(source.path)) paths.add(source.path);
    }
  }
  return paths;
}

function loadSource(plan: OsvNpmSourcePlan, file: string): NpmSourceFile | undefined {
  const before = plan.locks.get(file);
  if (!before || !validatedFindingFile(file)) return undefined;
  const bytes = readObservedNpmLockfile(plan.physicalRoot, file, before);
  const lines = bytes && osvNpmLockLines(bytes);
  return lines?.size ? { file, lines } : undefined;
}

export async function readOsvProjectNpmLines(
  plan: OsvNpmSourcePlan,
  report: OsvReport,
): Promise<OsvProjectNpmLines | undefined> {
  if (!report.count || report.gap || report.unidentifiedSource) return undefined;
  if ((await realpath(plan.root).catch(() => undefined)) !== plan.physicalRoot) return undefined;
  const planned = plannedSpellings(plan);
  const checked = new Map<string, NpmSourceFile | undefined>();
  const sources = new Map<string, NpmSourceFile>();
  for (const path of reportedLockPaths(report)) {
    const file = planned.get(sourceSpelling(path));
    if (!file) continue;
    if (!checked.has(file)) checked.set(file, loadSource(plan, file));
    const source = checked.get(file);
    if (source) sources.set(path, source);
  }
  return sources.size ? sources : undefined;
}

export function bindOsvProjectNpmLine(
  finding: SecurityCheckResult,
  sources: OsvProjectNpmLines,
): SecurityCheckResult {
  return bindOsvFindingSource(finding, (source) => bindOsvProjectNpmSource(source, sources));
}

export function bindOsvProjectNpmSource(
  reported: FindingSource,
  sources: OsvProjectNpmLines,
): FindingSource {
  if (reported.revision) return reported;
  return locateOsvSourceLine(reported, (reportedFile, pkg) => {
    const source = pkg.ecosystem === "npm" ? sources.get(reportedFile) : undefined;
    return (
      source && {
        file: source.file,
        line: source.lines.get(JSON.stringify([pkg.name, pkg.version])),
      }
    );
  });
}
