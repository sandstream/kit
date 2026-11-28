import {
  reportText,
  scannerGap,
  scannerObject,
  scannerRecord,
  type ScannerGap,
} from "./check-scanner-evidence.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import type { SecurityCheckResult, TrufflehogFinding } from "./check-security.js";
import { falsePositiveMarkSchema } from "./finding-evidence.js";
import {
  reportedPositionOrLabels,
  reportedSourcePosition,
  type FindingSource,
} from "./reported-source-evidence.js";

const NOT_GIT_REPOSITORY =
  /^fatal: not a git repository(?: \(or any of the parent directories\)(?:: \.git)?)?\r?\n(?:Stopping at filesystem boundary \(GIT_DISCOVERY_ACROSS_FILESYSTEM not set\)\.\r?\n)?$/;
const TRUFFLEHOG_FINDINGS_EXIT = 183;
const TRUFFLEHOG_SUMMARY = "finished scanning";
const TRUFFLEHOG_EXIT_LOG = "exiting with code 183 because results were found";
const TRUFFLEHOG_HOOK_LOG =
  "Running as a pre-commit hook, overriding default flags for hook context";

export interface SecretsIgnoreEntry {
  commit: string;
  file: string;
  detector: string;
  reason: string;
}

const REASON_PREFIX = "# reason:";

function secretsIgnoreEntry(identity: string, precedingLine = ""): SecretsIgnoreEntry | undefined {
  const parts = identity.split(":").map((part) => part.trim());
  const [commit, file, detector] = parts;
  if (parts.length !== 3 || !/^[0-9a-f]{7,40}$/i.test(commit) || !file || !detector)
    return undefined;
  const reasonLine = precedingLine.trim();
  if (!reasonLine.startsWith(REASON_PREFIX)) return undefined;
  const mark = falsePositiveMarkSchema.safeParse({
    reason: reasonLine.slice(REASON_PREFIX.length),
  });
  if (!mark.success) return undefined;
  return { commit: commit.toLowerCase(), file, detector, reason: mark.data.reason };
}

/** Each exception gets the reason on the physical line immediately above it. */
export function readSecretsIgnore(text: string): {
  entries: SecretsIgnoreEntry[];
  invalidLines: number[];
} {
  const entries: SecretsIgnoreEntry[] = [];
  const invalidLines: number[] = [];
  const lines = text.split("\n");
  for (const [index, line] of lines.entries()) {
    const identity = line.trim();
    if (!identity || identity.startsWith("#")) continue;
    const entry = secretsIgnoreEntry(identity, lines[index - 1]);
    if (entry) entries.push(entry);
    else invalidLines.push(index + 1);
  }
  return { entries, invalidLines };
}

export function parseSecretsIgnore(text: string): SecretsIgnoreEntry[] {
  return readSecretsIgnore(text).entries;
}

function trufflehogSource(
  finding: TrufflehogFinding,
  line: unknown,
  rawV2: unknown,
): Omit<FindingSource, "severity"> {
  const secrets = [finding.raw, rawV2].filter(reportText).map((value) => value.trim());
  const safe = (value: string | undefined) =>
    value !== undefined && !secrets.some((secret) => value.includes(secret));
  const { file, detector, commit } = finding;
  const revision =
    commit && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(commit) && safe(commit) ? commit : undefined;
  // TruffleHog also scans commit metadata. Its chunk line does not locate a file in the tree.
  const metadataOnly = file === undefined && revision !== undefined;
  const evidence = reportedPositionOrLabels(
    file !== undefined && !safe(file) ? null : file,
    metadataOnly ? undefined : line,
    detector !== undefined && !safe(detector) ? null : detector,
  );
  return { evidence, ...(revision ? { revision } : {}) };
}

export function historyFindingEvidence(
  sources: FindingSource[],
  invalidIgnoreLines: number[],
): Partial<SecurityCheckResult> {
  if (!sources.length && !invalidIgnoreLines.length) return {};
  const findingSources = sources.concat(
    invalidIgnoreLines.map((line): FindingSource => ({
      severity: "medium",
      evidence: reportedSourcePosition(".kit-secretsignore", line, "invalid-secrets-ignore-entry"),
    })),
  );
  const located = findingSources.filter(({ evidence }) => evidence.status === "located").length;
  return {
    hasFindings: true,
    findingSources,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: findingSources.length - located,
  };
}

function trufflehogGitMetadata(
  record: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const metadata = scannerRecord(record.SourceMetadata) ? record.SourceMetadata : undefined;
  const data = scannerRecord(metadata?.Data) ? metadata.Data : undefined;
  return scannerRecord(data?.Git) ? data.Git : undefined;
}

export function readTrufflehogFinding(record: Record<string, unknown>, detector: string) {
  const git = trufflehogGitMetadata(record);
  const fileLabel = typeof git?.file === "string" ? git.file : undefined;
  const file = fileLabel || undefined;
  const commit = typeof git?.commit === "string" ? git.commit : undefined;
  const finding: TrufflehogFinding = {
    verified: record.Verified === true,
    raw: typeof record.Raw === "string" ? record.Raw : "",
    detector,
    file,
    commit,
  };
  const source = trufflehogSource(finding, git?.line, record.RawV2);
  const valid =
    typeof record.Verified === "boolean" &&
    typeof record.Raw === "string" &&
    git !== undefined &&
    fileLabel === git.file &&
    commit === git.commit &&
    (file !== undefined || source.revision !== undefined);
  return { finding, valid, source };
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

type HistoryScope =
  | { kind: "outside" }
  | { kind: "unknown"; gap: ScannerGap }
  | { kind: "repository"; hasContent: boolean; limit?: ScannerGap };

export async function gitHistoryScope(
  root: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<HistoryScope> {
  const options = { timeout: 5_000, cwd: root, env: { ...env, LC_ALL: "C" } };
  const scope = await execFileNoThrow("git", ["rev-list", "--max-count=1", "--all"], options);
  if (scope.exitCode === 128 && scope.stdout === "" && NOT_GIT_REPOSITORY.test(scope.stderr)) {
    return { kind: "outside" };
  }
  const gap = scannerGap({ count: 0 }, scope);
  if (gap) return { kind: "unknown", gap };
  if (
    scope.stderr ||
    (scope.stdout && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})\r?\n$/.test(scope.stdout))
  ) {
    return {
      kind: "unknown",
      gap: { status: "malformed", reason: "Git returned unexpected history scope evidence" },
    };
  }
  const hasContent = scope.stdout !== "";
  return { kind: "repository", hasContent, limit: await historyScopeLimit(options) };
}

async function historyScopeLimit(options: {
  timeout: number;
  cwd: string;
  env: NodeJS.ProcessEnv;
}): Promise<ScannerGap | undefined> {
  const result = await execFileNoThrow("git", ["rev-parse", "--is-shallow-repository"], options);
  if (!result.ok || result.stderr || !/^(true|false)\r?\n$/.test(result.stdout)) {
    return { status: "partial", reason: "Git could not confirm the history depth" };
  }
  if (result.stdout.startsWith("true")) {
    return {
      status: "partial",
      reason: "a shallow clone exposes only part of the Git history reachable from local refs",
    };
  }
  return undefined;
}

interface HistoryFindingCounts {
  verified: number;
  unverified: number;
  malformed: boolean;
}

function trufflehogSummaryGap(
  summary: Record<string, unknown> | undefined,
  findings: HistoryFindingCounts,
  usedFindingsExit: boolean,
): ScannerGap | undefined {
  if (summary?.msg !== TRUFFLEHOG_SUMMARY) {
    return { status: "missing", reason: "TruffleHog returned no completion record" };
  }
  if (
    summary.level !== "info-0" ||
    !reportText(summary.trufflehog_version) ||
    !isCount(summary.chunks) ||
    !isCount(summary.bytes) ||
    !isCount(summary.verified_secrets) ||
    !isCount(summary.unverified_secrets)
  ) {
    return { status: "malformed", reason: "TruffleHog returned an invalid completion record" };
  }
  if (summary.chunks === 0 || summary.bytes === 0) {
    return { status: "partial", reason: "TruffleHog reported zero coverage for committed content" };
  }
  if (
    summary.verified_secrets !== findings.verified ||
    summary.unverified_secrets !== findings.unverified ||
    usedFindingsExit !== findings.verified + findings.unverified > 0
  ) {
    return {
      status: "partial",
      reason: "TruffleHog findings did not match its completion record and exit status",
    };
  }
  return undefined;
}

function trufflehogReportGap(
  scan: ExecResult,
  findings: HistoryFindingCounts,
): ScannerGap | undefined {
  if (findings.malformed || (scan.stdout && !scan.stdout.endsWith("\n"))) {
    return { status: "malformed", reason: "TruffleHog returned invalid finding records" };
  }

  // JSON mode writes findings to stdout and the completion record to stderr.
  const logs = scan.stderr.split(/\r?\n/);
  if (logs.pop() !== "")
    return { status: "malformed", reason: "TruffleHog diagnostics were incomplete" };
  const exitLog = scannerObject(logs.at(-1) ?? "");
  if (exitLog?.msg === TRUFFLEHOG_EXIT_LOG && scan.exitCode === TRUFFLEHOG_FINDINGS_EXIT) {
    logs.pop();
  }
  const finalLog = logs.pop();
  const summary = scannerObject(finalLog ?? "");
  if (finalLog !== undefined && !summary) {
    return { status: "malformed", reason: "TruffleHog returned invalid diagnostics" };
  }
  if (logs.some(unexpectedTrufflehogLog)) {
    return { status: "partial", reason: "TruffleHog reported unexpected diagnostics" };
  }
  return trufflehogSummaryGap(summary, findings, scan.exitCode === TRUFFLEHOG_FINDINGS_EXIT);
}

function unexpectedTrufflehogLog(line: string): boolean {
  const log = scannerObject(line);
  return (
    !log ||
    !/^info-[012]$/.test(String(log.level)) ||
    !reportText(log.msg) ||
    log.msg === TRUFFLEHOG_SUMMARY ||
    log.msg === TRUFFLEHOG_HOOK_LOG ||
    log.error != null ||
    /^(fatal|error):/i.test(String(log.msg))
  );
}

export function trufflehogHistoryGap(
  scan: ExecResult,
  findings: HistoryFindingCounts,
): ScannerGap | undefined {
  const count = findings.verified + findings.unverified;
  const executionGap = scannerGap({ count }, scan, { findings: TRUFFLEHOG_FINDINGS_EXIT });
  if (executionGap) return executionGap;
  const gap = trufflehogReportGap(scan, findings);
  return gap && count > 0 ? { ...gap, status: "partial" } : gap;
}

export interface BasicSecretMatch {
  file: string;
  line: number;
  content: string;
}

export function readBasicSecretGrep(process: ExecResult): {
  matches: BasicSecretMatch[];
  gap?: ScannerGap;
} {
  const matches: BasicSecretMatch[] = [];
  // With -z -n, Git emits a NUL after the filename and the line number.
  const row = /([^\0]+)\0([1-9]\d*)\0([^\n\0]*)\n/gy;
  let parsedLength = 0;
  for (const match of process.stdout.matchAll(row)) {
    matches.push({ file: match[1], line: Number(match[2]), content: match[3] });
    parsedLength = match.index + match[0].length;
  }
  if (grepNoMatch(process)) return { matches };

  const count = matches.length;
  const gap = scannerGap({ count }, process);
  if (gap) return { matches, gap };
  if (process.stderr || parsedLength !== process.stdout.length || count === 0) {
    return {
      matches,
      gap: {
        status: count > 0 ? "partial" : "malformed",
        reason: "Git grep returned unexpected output or diagnostics",
      },
    };
  }
  return { matches };
}

function grepNoMatch(scan: ExecResult): boolean {
  return (
    scan.exitCode === 1 &&
    !scan.noNumericExitStatus &&
    !scan.timedOut &&
    !scan.truncated &&
    !scan.didNotStart &&
    scan.stdout === "" &&
    scan.stderr === ""
  );
}
