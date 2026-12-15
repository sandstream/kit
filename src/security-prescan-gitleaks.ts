import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import {
  isOtherScannerFormat,
  scannerGap,
  scannerRecord,
  type ScannerGap,
} from "./check-scanner-evidence.js";
import { findingEvidenceSchema } from "./finding-evidence.js";
import {
  reportedPositionOrLabels,
  validatedFindingFile,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import {
  prepareGitleaksComparison,
  type GitleaksComparisonWitness,
  type PreparedGitleaksComparison,
} from "./security-prescan-gitleaks-scope.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { parseJsonObject } from "./utils/json-object.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const FINDING_EXIT = 21;
const SCANNER_TIMEOUT_MS = 60_000;
const OUTPUT_LIMIT = 4 * 1024 * 1024;
const MAX_REPORT_BYTES = 8 * 1024 * 1024;
const REPORT_PREFIX = Buffer.from('{"native":');
const REPORT_SUFFIX = Buffer.from("}");
type Run = (args: string[], cwd: string) => Promise<ExecResult>;

export type GitleaksPrescanResult =
  | {
      status: "complete" | "complete-empty";
      findingSources: FindingSource[];
      comparisonWitness?: GitleaksComparisonWitness;
    }
  | (Pick<ScannerGap, "status" | "reason"> & {
      findingSources: FindingSource[];
      missingTool?: true;
      comparisonWitness?: undefined;
    });

type Report = { findingSources: FindingSource[]; gap?: ScannerGap };
type ResolvedRunner = { binary: string; env: NodeJS.ProcessEnv };

function nativeRun(binary: string, env: NodeJS.ProcessEnv): Run {
  return (args, cwd) =>
    execFileNoThrow(binary, args, {
      cwd,
      env,
      timeout: SCANNER_TIMEOUT_MS,
      maxBuffer: OUTPUT_LIMIT,
    });
}

async function resolveRunner(): Promise<ResolvedRunner | undefined> {
  const caller = process.cwd();
  const config = process.env.GITLEAKS_CONFIG;
  const env =
    config && !isAbsolute(config)
      ? { ...process.env, GITLEAKS_CONFIG: resolve(caller, config) }
      : process.env;
  // Select the executable from the caller's tool profile before setting the target cwd.
  const binary = await resolveToolBin("gitleaks");
  if (!binary) return undefined;
  return { binary: resolve(caller, binary), env };
}

function reportGap(status: ScannerGap["status"], reason: string): Report {
  return { findingSources: [], gap: { status, reason } };
}

/** A scanner's Git path may refer to a file that never exists in the current checkout. */
export function gitleaksHistoricalFile(raw: unknown): string | undefined {
  const file = validatedFindingFile(raw);
  if (!file || /^(?:\/|[a-z][a-z\d+.-]*:)|\\/i.test(file)) return undefined;
  const segments = file.split("/");
  return segments.some((part) => part === "" || part === "." || part === "..") ? undefined : file;
}

function ruleId(value: unknown): string | undefined {
  const id = validatedFindingLabel(value);
  return findingEvidenceSchema.shape.pattern.safeParse(id).success ? id : undefined;
}

function gitRevision(value: unknown): string | undefined {
  return typeof value === "string" && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value)
    ? value.toLowerCase()
    : undefined;
}

function sourceFinding(row: unknown): FindingSource | undefined {
  if (!scannerRecord(row)) return undefined;
  const file = gitleaksHistoricalFile(row.File);
  const rule = ruleId(row.RuleID);
  if (!file && !rule) return undefined;
  const line = findingEvidenceSchema.shape.line.safeParse(row.StartLine);
  const revision = gitRevision(row.Commit);
  // An unbound line cannot be attributed to a particular version of a Git file.
  const position = file && rule && revision && line.success ? line.data : undefined;
  return {
    severity: "critical",
    ...(revision && { revision }),
    evidence: reportedPositionOrLabels(file, position, rule),
  };
}

function parseReport(bytes: Buffer | null): Report {
  if (bytes === null) return reportGap("missing", "Gitleaks did not write a JSON report");
  const parsed = parseJsonObject(
    Buffer.concat([REPORT_PREFIX, bytes, REPORT_SUFFIX]),
    MAX_REPORT_BYTES + REPORT_PREFIX.length + REPORT_SUFFIX.length,
  );
  if ("issues" in parsed || Object.keys(parsed.value).length !== 1)
    return reportGap("malformed", "Gitleaks report could not be read as bounded UTF-8 JSON");
  const native = parsed.value.native;
  if (!Array.isArray(native)) {
    return scannerRecord(native) && isOtherScannerFormat(native)
      ? reportGap("unsupported", "Gitleaks did not write the requested report format")
      : reportGap("malformed", "Gitleaks report is not an array");
  }
  const findingSources = native.map(sourceFinding).filter((row) => row !== undefined);
  const incomplete =
    findingSources.length !== native.length ||
    findingSources.some(({ evidence }) => evidence.status !== "located");
  return {
    findingSources,
    ...(incomplete && {
      gap: { status: "partial", reason: "Gitleaks report contains incomplete source records" },
    }),
  };
}

function readReport(path: string): Report {
  try {
    return parseReport(readRegularFileBytesIfPresent(path, MAX_REPORT_BYTES));
  } catch {
    return reportGap("malformed", "Gitleaks report could not be read as bounded UTF-8 JSON");
  }
}

function completedRun(result: ExecResult): boolean {
  return (
    !result.didNotStart &&
    !result.noNumericExitStatus &&
    !result.timedOut &&
    !result.truncated &&
    (result.ok ? result.exitCode === 0 : result.exitCode === FINDING_EXIT)
  );
}

function settle(result: ExecResult, { findingSources, gap }: Report): GitleaksPrescanResult {
  if (!completedRun(result)) {
    const failure = scannerGap({ count: findingSources.length }, result, {
      findings: FINDING_EXIT,
    });
    return {
      status: failure?.status ?? "unavailable",
      reason: failure?.reason ?? "Gitleaks did not complete",
      findingSources,
      ...(result.didNotStart && result.spawnErrorCode === "ENOENT" && { missingTool: true }),
    };
  }
  if (gap) return { status: gap.status, reason: gap.reason, findingSources };
  const found = findingSources.length > 0;
  if (found !== (result.exitCode === FINDING_EXIT)) {
    return {
      status: "partial",
      reason: "Gitleaks report disagrees with the scanner exit code",
      findingSources,
    };
  }
  return { status: found ? "complete" : "complete-empty", findingSources };
}

async function collect(
  repo: string,
  report: string,
  execute: Run,
  additional: readonly string[] = [],
): Promise<GitleaksPrescanResult> {
  try {
    const result = await execute(
      [
        "detect",
        "--source",
        repo,
        "--redact=100",
        "--no-banner",
        "--exit-code",
        String(FINDING_EXIT),
        "--report-format",
        "json",
        "--report-path",
        report,
        ...additional,
      ],
      repo,
    );
    return settle(result, readReport(report));
  } catch {
    return { status: "unavailable", reason: "Gitleaks could not be run", findingSources: [] };
  }
}

async function collectComparable(
  repo: string,
  workspace: string,
  runner: ResolvedRunner,
): Promise<GitleaksPrescanResult | undefined> {
  const prepared = await prepareGitleaksComparison({ repo, workspace, ...runner });
  if (!prepared) return undefined;
  return collectPreparedGitleaksReport(
    prepared,
    join(workspace, "comparable-report.json"),
    nativeRun(runner.binary, prepared.env),
  );
}

/** Keep positive evidence already read from the private snapshot when coverage cannot be confirmed. */
export async function collectPreparedGitleaksReport(
  prepared: PreparedGitleaksComparison,
  report: string,
  execute: Run,
): Promise<GitleaksPrescanResult | undefined> {
  const result = await collect(prepared.root, report, execute, prepared.args);
  if (result.status !== "complete" && result.status !== "complete-empty")
    return result.findingSources.length > 0 ? result : undefined;
  if (await prepared.confirm()) return { ...result, comparisonWitness: prepared.witness };
  if (result.findingSources.length === 0) return undefined;
  return {
    status: "partial",
    reason: "Could not confirm the Git history scanned by Gitleaks",
    findingSources: result.findingSources,
  };
}

/** Collect a bounded native report and never project scanner output or raw finding fields. */
export async function runGitleaksPrescan(
  repo: string,
  execute?: Run,
): Promise<GitleaksPrescanResult> {
  const root = resolve(repo);
  const resolved = execute ? undefined : await resolveRunner();
  const run = resolved ? nativeRun(resolved.binary, resolved.env) : execute;
  if (!run)
    return {
      status: "unavailable",
      reason: "Gitleaks executable could not be resolved",
      findingSources: [],
      missingTool: true,
    };
  let workspace: string;
  try {
    workspace = await mkdtemp(join(tmpdir(), "kit-gitleaks-report-"));
  } catch {
    return {
      status: "unavailable",
      reason: "Could not create a private Gitleaks report directory",
      findingSources: [],
    };
  }
  let result: GitleaksPrescanResult;
  let removed: boolean;
  try {
    const comparable = resolved && (await collectComparable(root, workspace, resolved));
    result = comparable ?? (await collect(root, join(workspace, "report.json"), run));
  } finally {
    removed = await rm(workspace, {
      recursive: true,
      force: true,
      maxRetries: 3,
      retryDelay: 50,
    }).then(
      () => true,
      () => false,
    );
  }
  return removed
    ? result
    : {
        status: "partial",
        reason: "Could not remove the temporary Gitleaks report directory",
        findingSources: result.findingSources,
      };
}
