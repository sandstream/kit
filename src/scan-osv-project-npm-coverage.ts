import { realpath } from "node:fs/promises";
import { basename, resolve, sep } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { sanitizeDisplayText } from "./display-text.js";
import type { OsvReport } from "./osv-report.js";
import { validatedFindingFile, type FindingSource } from "./reported-source-evidence.js";
import {
  observePlannedNpmLockfiles,
  readObservedNpmLockfile,
  type NpmLockObservation,
} from "./scan-npm-lock-observation.js";
import { osvNpmIdentityKey, readOsvNpmLockInventory } from "./scan-osv-npm-lock-inventory.js";
import { osvNpmLockLines } from "./scan-osv-npm-lock-lines.js";
import { bindOsvFindingSource, locateOsvSourceLine } from "./scan-osv-sbom-lines.js";

type OsvNpmSourcePlan = {
  root: string;
  physicalRoot: string | undefined;
  files: string[];
  locks: ReadonlyMap<string, NpmLockObservation>;
};
type NpmSourceFile = { file: string; lines: ReadonlyMap<string, number> };
export type OsvProjectNpmLines = ReadonlyMap<string, NpmSourceFile>;
type NpmCoverage = { lines?: OsvProjectNpmLines; gap?: ScannerGap };
type LockInventory = ReturnType<typeof readOsvNpmLockInventory>;
type ReportedNpmSource = {
  spellings: string[];
  keys: Set<string>;
  workspaceLinks: Set<string>;
  unsupportedRows: boolean;
  sourceConflict: boolean;
};

const NPM_LOCK_FILES = new Set(["package-lock.json", "npm-shrinkwrap.json"]);

export async function observeOsvNpmSources(
  root: string,
  files: readonly string[],
): Promise<OsvNpmSourcePlan | undefined> {
  const npmFiles = files
    .filter((file) => NPM_LOCK_FILES.has(basename(file)))
    .map((file) => file.split(sep).join("/"));
  if (npmFiles.length === 0) return undefined;
  const physicalRoot = await realpath(root).catch(() => undefined);
  const locks = physicalRoot ? observePlannedNpmLockfiles(physicalRoot, npmFiles) : new Map();
  return { root: resolve(root), physicalRoot, files: npmFiles, locks };
}

function sourceSpelling(file: string): string {
  return file
    .split(sep)
    .join("/")
    .split("/")
    .filter((part) => part !== ".")
    .join("/");
}

function candidateSpellings(
  root: string,
  physicalRoot: string | undefined,
  file: string,
): string[] {
  return [file, resolve(root, file), resolve(physicalRoot ?? root, file)].map(sourceSpelling);
}

function plannedSpellings({ root, physicalRoot, files }: OsvNpmSourcePlan) {
  const paths = new Map<string, string>();
  for (const file of files) {
    for (const name of candidateSpellings(root, physicalRoot, file)) paths.set(name, file);
  }
  return paths;
}

function reportedLockPaths(report: OsvReport): Set<string> {
  const paths = new Set<string>();
  for (const { source, package: pkg } of report.packages) {
    if (source?.type === "lockfile" && pkg?.ecosystem === "npm" && pkg.version) {
      paths.add(source.path);
    }
  }
  return paths;
}

function npmLockSpelling(path: string): boolean {
  const name = basename(path);
  return NPM_LOCK_FILES.has(sep === "\\" ? name.toLowerCase() : name);
}

async function windowsLockAlias(
  plan: OsvNpmSourcePlan | undefined,
  planned: ReadonlyMap<string, string>,
  path: string,
): Promise<string | undefined> {
  if (sep !== "\\" || !plan || !npmLockSpelling(path)) return undefined;
  const physical = await realpath(resolve(plan.root, path)).catch(() => undefined);
  const file = physical && planned.get(sourceSpelling(physical));
  if (!file || plan.locks.get(file)?.path !== physical) return undefined;
  const alias = path.toLowerCase();
  return candidateSpellings(plan.root, plan.physicalRoot, file).some(
    (candidate) => candidate.toLowerCase() === alias,
  )
    ? file
    : undefined;
}

function addReportedPackages(row: ReportedNpmSource, packages: OsvReport["inventory"]): void {
  for (const { ecosystem, name, version, reportedRevision } of packages) {
    const isNpm = !reportedRevision && ecosystem === "npm";
    const key = isNpm && osvNpmIdentityKey(name, version);
    if (key) row.keys.add(key);
    else if (isNpm && version === "") row.workspaceLinks.add(name);
    else row.unsupportedRows = true;
  }
}

async function reportedInventories(plan: OsvNpmSourcePlan | undefined, report: OsvReport) {
  const planned = plan ? plannedSpellings(plan) : new Map<string, string>();
  const reported = new Map<string, ReportedNpmSource>();
  let unobserved: ScannerGap | undefined;
  for (const [source, packages] of report.inventoryBySource) {
    const path = sourceSpelling(source.path);
    const file = planned.get(path) ?? (await windowsLockAlias(plan, planned, path));
    if (!file) {
      if (npmLockSpelling(path)) {
        unobserved ??= { status: "partial", reason: "OSV reported an unobserved npm lockfile" };
      }
      continue;
    }
    const row = reported.get(file) ?? {
      spellings: [],
      keys: new Set<string>(),
      workspaceLinks: new Set<string>(),
      unsupportedRows: false,
      sourceConflict: false,
    };
    reported.set(file, row);
    if (source.type !== "lockfile") {
      row.sourceConflict = true;
      continue;
    }
    row.spellings.push(source.path);
    addReportedPackages(row, packages);
  }
  return { reported, unobserved };
}

function compareInventory(
  file: string,
  inventory: LockInventory,
  reported: ReportedNpmSource,
): ScannerGap | undefined {
  const name = sanitizeDisplayText(file);
  if (reported.sourceConflict)
    return { status: "partial", reason: `OSV reported a different source type for ${name}` };
  if ("status" in inventory) return { ...inventory, reason: `${name}: ${inventory.reason}` };
  if (
    inventory.keys.size !== reported.keys.size ||
    [...inventory.keys].some((key) => !reported.keys.has(key))
  )
    return { status: "partial", reason: `OSV package versions do not match ${name}` };
  if (
    reported.unsupportedRows ||
    [...reported.workspaceLinks].some((link) => !inventory.workspaceLinks?.has(link))
  )
    return { status: "partial", reason: `OSV reported unverified package identities for ${name}` };
  return undefined;
}

function observedLockBytes(
  plan: OsvNpmSourcePlan,
  file: string,
  root: string | undefined,
): Buffer | undefined {
  const observed = plan.locks.get(file);
  return root && observed ? readObservedNpmLockfile(root, file, observed) : undefined;
}

function addLocatedLines(
  file: string,
  bytes: Buffer,
  claim: ReportedNpmSource,
  located: ReadonlySet<string>,
  sources: Map<string, NpmSourceFile>,
): void {
  if (claim.sourceConflict || !validatedFindingFile(file)) return;
  const spellings = claim.spellings.filter((path) => located.has(path));
  if (spellings.length === 0) return;
  const lines = osvNpmLockLines(bytes);
  if (!lines?.size) return;
  for (const path of spellings) sources.set(path, { file, lines });
}

export async function readOsvProjectNpmCoverage(
  plan: OsvNpmSourcePlan | undefined,
  report: OsvReport,
  scope: "planned" | "reported",
): Promise<NpmCoverage> {
  if (report.gap || report.unidentifiedSource) return {};
  const { reported, unobserved } = await reportedInventories(plan, report);
  if (!plan) return { gap: unobserved };
  const targets = scope === "planned" ? plan.files : reported.keys();
  const currentRoot = await realpath(plan.root).catch(() => undefined);
  const stableRoot = currentRoot === plan.physicalRoot ? currentRoot : undefined;
  const located = reportedLockPaths(report);
  const sources = new Map<string, NpmSourceFile>();
  let gap = unobserved;
  for (const file of targets) {
    const claim = reported.get(file);
    if (!claim) {
      gap ??= { status: "partial", reason: `OSV did not identify ${sanitizeDisplayText(file)}` };
      continue;
    }
    const bytes = observedLockBytes(plan, file, stableRoot);
    if (!bytes) {
      gap ??= {
        status: "partial",
        reason: `${sanitizeDisplayText(file)} could not be verified or changed during the scan`,
      };
      continue;
    }
    const inventory = readOsvNpmLockInventory(bytes);
    gap ??= compareInventory(file, inventory, claim);
    if ("keys" in inventory) addLocatedLines(file, bytes, claim, located, sources);
  }
  return { gap, lines: sources.size ? sources : undefined };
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
