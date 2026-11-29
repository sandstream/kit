import { createHash } from "node:crypto";
import { lstatSync, opendirSync, realpathSync, type BigIntStats } from "node:fs";
import { join, resolve } from "node:path";
import {
  CATALOG_STALE_AFTER_DAYS,
  ensureBumblebee,
  isCatalogStale,
  runScan,
  type BumblebeeFinding,
  type ScannerInstall,
} from "./bumblebee.js";
import { bumblebeeFindingSource, bumblebeeSeverity } from "./bumblebee-report.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import {
  readRegularFileDigest,
  RegularFileDigestError,
  sameFileObservation,
} from "./regular-file-digest.js";
import type { PrescanFinding, Severity } from "./security-prescan.js";

const PROFILE = "project";
const MAX_DURATION = "60s";
const MAX_INPUT_BYTES = 256 * 1024 * 1024;
const MAX_CATALOG_DIRECTORY_ENTRIES = 1024;
const COVERAGE_REMEDIATION = "Run `kit check` to review scanner coverage";

type CoverageGap = Omit<ScannerGap, "status"> & { status: ScannerGap["status"] | "stale" };
type CatalogInput = { path: string; info: BigIntStats };
type CatalogCoverage =
  { gap: CoverageGap } | { digest: string; names: string[]; inputs: CatalogInput[]; mtime: number };

export interface PreparedBumblebee extends ScannerInstall {
  coverage: CatalogCoverage;
}

interface BumblebeePrescanResult {
  rows: PrescanFinding[];
  witness?: { repo: string; catalog: string };
}

function finding(
  repo: string,
  category: string,
  severity: Severity,
  detail: string,
  remediation: string,
): PrescanFinding {
  return { timestamp: new Date().toISOString(), repo, category, severity, detail, remediation };
}

function coverageFinding(repo: string, gap: CoverageGap, detail: string): PrescanFinding {
  return {
    ...finding(repo, "bumblebee-coverage", "info", detail, COVERAGE_REMEDIATION),
    evidenceStatus: gap.status,
    ...(gap.didNotStart && { didNotRun: gap.didNotStart }),
  };
}

function catalogNames(dir: string): string[] {
  const result: string[] = [];
  const directory = opendirSync(dir);
  try {
    let count = 0;
    for (let entry = directory.readSync(); entry; entry = directory.readSync()) {
      if (++count > MAX_CATALOG_DIRECTORY_ENTRIES) throw new RegularFileDigestError("input-limit");
      if (entry.name.endsWith(".json")) result.push(entry.name);
    }
    return result.sort();
  } finally {
    directory.closeSync();
  }
}

function catalogInput(path: string): CatalogInput {
  return { path, info: lstatSync(path, { bigint: true }) };
}

function inputDigests(inputs: CatalogInput[]): string[] {
  let remaining = MAX_INPUT_BYTES;
  return inputs.map(({ path, info }) => {
    const { sha256, size } = readRegularFileDigest(path, info, remaining);
    remaining -= size;
    return sha256;
  });
}

function staleCatalogGap(mtime: number): CoverageGap | undefined {
  const { stale, ageDays } = isCatalogStale(mtime, Date.now());
  if (stale) {
    return {
      status: "stale",
      reason: `bumblebee threat_intel catalog is ${ageDays} days old (threshold: ${CATALOG_STALE_AFTER_DAYS}d). New supply-chain compromises may not be detected.`,
    };
  }
}

function readCatalogCoverage(install: ScannerInstall): CatalogCoverage {
  const names = catalogNames(install.catalogDir);
  if (!names.length)
    return {
      gap: {
        status: "missing",
        reason: `bumblebee threat_intel catalog directory empty: ${install.catalogDir}`,
      },
    };
  const catalogs = names.map((name) => catalogInput(join(install.catalogDir, name)));
  const mtime = Math.max(...catalogs.map(({ info }) => Number(info.mtimeMs)));
  const stale = staleCatalogGap(mtime);
  if (stale) return { gap: stale };
  const inputs = [catalogInput(install.binPath), ...catalogs];
  const digests = inputDigests(inputs);
  const digest = createHash("sha256")
    .update(
      JSON.stringify([
        "bumblebee-prescan/v1",
        PROFILE,
        "-findings-only",
        MAX_DURATION,
        names,
        digests,
      ]),
    )
    .digest("hex");
  return { digest, names, inputs, mtime };
}

function readCoverageGap(error: unknown): CoverageGap {
  if (error instanceof RegularFileDigestError) {
    if (error.code === "unsupported-file")
      return { status: "unsupported", reason: "Bumblebee inputs must be regular files" };
    if (error.code === "input-limit")
      return { status: "partial", reason: "Bumblebee inputs exceed Kit's coverage limits" };
    return { status: "partial", reason: "Bumblebee inputs changed while Kit read them" };
  }
  if (error instanceof Error && "code" in error && error.code === "ENOENT")
    return { status: "missing", reason: "Bumblebee scanner or catalog files are missing" };
  return { status: "unavailable", reason: "Kit could not verify the Bumblebee inputs" };
}

function prepareCoverage(install: ScannerInstall): PreparedBumblebee {
  try {
    const canonical = {
      binPath: realpathSync(install.binPath),
      catalogDir: realpathSync(install.catalogDir),
    };
    return { ...canonical, coverage: readCatalogCoverage(canonical) };
  } catch (error) {
    return { ...install, coverage: { gap: readCoverageGap(error) } };
  }
}

function verifyCatalogUnchanged(install: PreparedBumblebee): CatalogCoverage {
  const { coverage } = install;
  if ("gap" in coverage) return coverage;
  const changed: CatalogCoverage = {
    gap: { status: "partial", reason: "Bumblebee inputs changed during prescan" },
  };
  try {
    const names = catalogNames(install.catalogDir);
    if (names.length !== coverage.names.length) return changed;
    if (names.some((name, index) => name !== coverage.names[index])) return changed;
    for (const { path, info } of coverage.inputs) {
      if (!sameFileObservation(info, catalogInput(path).info)) return changed;
    }
    const gap = staleCatalogGap(coverage.mtime);
    return gap ? { gap } : coverage;
  } catch {
    return changed;
  }
}

function catalogCategory(status: CoverageGap["status"]): string {
  if (status === "missing") return "bumblebee-catalog-missing";
  if (status === "stale") return "bumblebee-catalog-stale";
  return "bumblebee-coverage";
}

export function checkBumblebeeCatalogStale(
  install: PreparedBumblebee,
  root: string,
): PrescanFinding[] {
  const coverage = verifyCatalogUnchanged(install);
  if (!("gap" in coverage)) return [];
  const { status, reason } = coverage.gap;
  return [
    {
      ...finding(
        root,
        catalogCategory(status),
        "medium",
        reason,
        "Refresh the Bumblebee threat catalog and rerun the prescan.",
      ),
      evidenceStatus: status,
    },
  ];
}

function exposureFinding(repo: string, match: BumblebeeFinding): PrescanFinding {
  const severity = bumblebeeSeverity(match.severity);
  const source = bumblebeeFindingSource(match, severity);
  // The scan still identifies the detector when both reported labels are invalid.
  if (!source.evidence.reported?.length) source.evidence.reported = [{ pattern: "bumblebee" }];
  return {
    ...finding(
      repo,
      "supply-chain",
      severity,
      `${match.ecosystem}/${match.packageName}@${match.version} matches catalog ${match.catalogName} (${match.catalogId}) in ${match.sourceFile}`,
      "investigate package; remove if not directly required; pin to last-known-good version",
    ),
    hasFindings: true,
    findingSources: [source],
    expectedReportedFindingCount: 1,
  };
}

function incompleteScan(
  repo: string,
  rows: PrescanFinding[],
  gap: CoverageGap,
): BumblebeePrescanResult {
  return {
    rows: [...rows, coverageFinding(repo, gap, `Bumblebee scan incomplete: ${gap.reason}`)],
  };
}

/** Keep readable exposure findings when scanner or catalog coverage is incomplete. */
export async function checkBumblebee(
  repo: string,
  install: PreparedBumblebee,
  scan = runScan,
): Promise<BumblebeePrescanResult> {
  try {
    const root = resolve(repo);
    const outcome = await scan({
      install,
      profile: PROFILE,
      roots: [root],
      cwd: root,
      maxDuration: MAX_DURATION,
      timeoutMs: 90_000,
    });
    const rows = outcome.findings.map((match) => exposureFinding(repo, match));
    if (outcome.gap) return incompleteScan(repo, rows, outcome.gap);
    const coverage = verifyCatalogUnchanged(install);
    if ("gap" in coverage) return incompleteScan(repo, rows, coverage.gap);
    return { rows, witness: { repo, catalog: coverage.digest } };
  } catch {
    return incompleteScan(repo, [], {
      status: "unavailable",
      reason: "the scanner failed unexpectedly",
    });
  }
}

export async function prepareBumblebee(
  root: string,
  findings: PrescanFinding[],
  { allowDownload }: { allowDownload?: boolean } = {},
): Promise<PreparedBumblebee | null> {
  let gap: CoverageGap = {
    status: "unavailable",
    reason: "scanner installation failed",
    didNotStart: true,
  };
  try {
    const { bumblebeeDownloadAllowed } = await import("./check-security.js");
    const ensured = await ensureBumblebee({
      allowDownload: allowDownload !== false && bumblebeeDownloadAllowed(),
    });
    if (ensured.install) return prepareCoverage(ensured.install);
    gap = {
      status: ensured.kind === "unsupported" ? "unsupported" : "unavailable",
      reason: ensured.reason ?? gap.reason,
      didNotStart: true,
    };
  } catch {
    // Keep the unavailable observation below.
  }
  findings.push(coverageFinding(root, gap, `Bumblebee scan unavailable: ${gap.reason}`));
  return null;
}
