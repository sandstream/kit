import { createHash } from "node:crypto";
import type { BigIntStats } from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { sanitizeDisplayText } from "./display-text.js";
import {
  reportedFindingLabels,
  validatedGitFindingFile,
  type FindingSource,
} from "./reported-source-evidence.js";
import type { PrescanBuiltinCheckId } from "./security-prescan-check-ids.js";
import type { PrescanFinding, Severity } from "./security-prescan.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { exec } from "./utils/exec.js";
import { sameIdentity } from "./utils/same-file.js";

const MAX_GITIGNORE_BYTES = 1024 * 1024;
const MAX_GIT_MARKER_BYTES = 8 * 1024;
const REQUIRED_GITIGNORE = [
  ".env",
  ".env.local",
  ".env.*.local",
  ".env.*.backup",
  "*.prod-backup",
  "*.pem",
  "id_rsa",
  ".kit/elevation.json",
];

export function prescanFinding(
  repo: string,
  category: string,
  severity: Severity,
  detail: string,
  remediation?: string,
): PrescanFinding {
  return { timestamp: new Date().toISOString(), repo, category, severity, detail, remediation };
}

function withReportedSources(
  row: PrescanFinding,
  labels: Array<{ file?: string; pattern?: string }>,
): PrescanFinding {
  const { severity, category } = row;
  const findingSources = labels.map<FindingSource>(({ file, pattern }) => ({
    ...(severity !== "info" && { severity }),
    evidence: reportedFindingLabels(file, pattern ?? category),
  }));
  return {
    ...row,
    hasFindings: true,
    findingSources,
    expectedReportedFindingCount: findingSources.length,
  };
}

class LocalCheckError extends Error {
  constructor(readonly status: "malformed" | "unsupported" | "unavailable") {
    super(status);
  }
}

async function entryIfPresent(path: string): Promise<BigIntStats | undefined> {
  try {
    return await lstat(path, { bigint: true });
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined;
    throw error;
  }
}

async function checkedEntry(
  path: string,
  kind: "directory" | "file",
): Promise<BigIntStats | undefined> {
  const info = await entryIfPresent(path);
  if (!info) return undefined;
  if (kind === "directory" ? !info.isDirectory() : !info.isFile()) {
    throw new LocalCheckError("unsupported");
  }
  return info;
}

async function requireSameEntry(path: string, before: BigIntStats): Promise<void> {
  const after = await lstat(path, { bigint: true });
  if (!sameFileObservation(before, after)) throw new LocalCheckError("unavailable");
}

function decodeInput(bytes: Buffer, preserveBom = false): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: preserveBom }).decode(bytes);
  } catch {
    throw new LocalCheckError("malformed");
  }
}

async function checkGitignoreHoles(repo: string): Promise<PrescanFinding[]> {
  const path = join(repo, ".gitignore");
  const entry = await entryIfPresent(path);
  if (!entry) {
    return [
      withReportedSources(
        prescanFinding(
          repo,
          "gitignore-missing",
          "high",
          "no .gitignore in repo root",
          "add .gitignore with at least: .env*, *.pem, id_rsa",
        ),
        [{ file: ".gitignore" }],
      ),
    ];
  }
  if (!entry.isFile() || entry.size > BigInt(MAX_GITIGNORE_BYTES)) {
    throw new LocalCheckError("unsupported");
  }
  const bytes = readRegularFileBytesIfPresent(path, MAX_GITIGNORE_BYTES, entry);
  if (!bytes) throw new LocalCheckError("unavailable");
  const lines = decodeInput(bytes)
    .split("\n")
    .map((line) => line.trim());
  const missing = REQUIRED_GITIGNORE.filter((pattern) => !lines.includes(pattern));
  if (!missing.length) return [];
  return [
    withReportedSources(
      prescanFinding(
        repo,
        "gitignore-holes",
        "medium",
        `missing ${missing.length} secret-leak patterns: ${missing.join(", ")}`,
        `append to .gitignore: ${missing.join(" ")}`,
      ),
      missing.map((pattern) => ({ file: ".gitignore", pattern })),
    ),
  ];
}

function trackedPathMatches(path: string): boolean {
  return (
    /(?:^|\/)\.env(?:\.|$)|\.pem$|\.key$|id_rsa$|\.prod-backup$|\.bak$/.test(path) &&
    !/\.(template|example|sample|dist|tmpl|patch|stub|mock|spec)$/.test(path) &&
    !/(?:^|\/)(node_modules|vendor|__tests__|tests?|fixtures?|demos?|private-demos?|examples?|samples?)\//.test(
      path,
    )
  );
}

async function checkTrackedSecretFiles(repo: string): Promise<PrescanFinding[]> {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^GIT_/i.test(key)) delete env[key];
  }
  const { stdout, stderr } = await exec(
    "git",
    ["-C", repo, "-c", "core.fsmonitor=false", "ls-files", "--cached", "-z", "--"],
    {
      env: { ...env, GIT_OPTIONAL_LOCKS: "0", GIT_NO_LAZY_FETCH: "1", GIT_ALLOW_PROTOCOL: "" },
      encoding: "buffer",
      timeout: 15000,
      maxBuffer: 20_000_000,
    },
  );
  if (stderr.length) throw new LocalCheckError("unavailable");
  if (stdout.length && stdout.at(-1) !== 0) throw new LocalCheckError("malformed");
  const matches = [...new Set(decodeInput(stdout, true).split("\0").filter(trackedPathMatches))];
  if (!matches.length) return [];
  const rule = "tracked-secret-files";
  const severity = "critical";
  return [
    withReportedSources(
      prescanFinding(
        repo,
        rule,
        severity,
        `${matches.length} tracked file(s) match secret-file pattern: ${matches.map(sanitizeDisplayText).join(", ")}`,
        "git rm --cached <file> ; add to .gitignore ; rotate any leaked credential",
      ),
      matches.map((path) => ({ file: validatedGitFindingFile(path) })),
    ),
  ];
}

async function checkWorkflowDrift(repo: string): Promise<PrescanFinding[] | undefined> {
  const dotGitHub = join(repo, ".github");
  const workflows = join(dotGitHub, "workflows");
  const parent = await checkedEntry(dotGitHub, "directory");
  if (!parent) return undefined;
  const folder = await checkedEntry(workflows, "directory");
  if (!folder) return undefined;
  let configured = false;
  for (const file of ["kit-security.yml", "security.yml"]) {
    configured = Boolean(await checkedEntry(join(workflows, file), "file"));
    if (configured) break;
  }
  await requireSameEntry(workflows, folder);
  await requireSameEntry(dotGitHub, parent);
  if (configured) return [];
  return [
    withReportedSources(
      prescanFinding(
        repo,
        "workflow-drift",
        "low",
        "no kit-security workflow in .github/workflows/",
        "copy templates/github/kit-security.yml from kit",
      ),
      [{ file: ".github/workflows" }],
    ),
  ];
}

async function checkAuditGap(repo: string): Promise<PrescanFinding[] | undefined> {
  const configPath = join(repo, ".kit.toml");
  const config = await checkedEntry(configPath, "file");
  if (!config) return undefined;
  const audit = await checkedEntry(join(repo, ".kit-audit.jsonl"), "file");
  await requireSameEntry(configPath, config);
  if (audit) return [];
  return [
    withReportedSources(
      prescanFinding(
        repo,
        "audit-gap",
        "info",
        "kit governance configured but .kit-audit.jsonl missing",
        "run any kit sensitive op to bootstrap; verify [governance.audit].enabled = true",
      ),
      [{ file: ".kit-audit.jsonl" }],
    ),
  ];
}

const checks = {
  "gitignore-holes": checkGitignoreHoles,
  "tracked-secret-files": checkTrackedSecretFiles,
  "workflow-drift": checkWorkflowDrift,
  "audit-gap": checkAuditGap,
};

async function observedGitDirectory(
  root: string,
  marker: BigIntStats,
): Promise<{ path: string; entry: BigIntStats } | undefined> {
  const markerPath = join(root, ".git");
  if (marker.isDirectory()) return { path: markerPath, entry: marker };
  if (!marker.isFile()) return undefined;
  const bytes = readRegularFileBytesIfPresent(markerPath, MAX_GIT_MARKER_BYTES, marker);
  if (!bytes) return undefined;
  const target = /^gitdir: ([^\r\n\0]+)\r?\n?$/.exec(decodeInput(bytes))?.[1];
  if (!target) return undefined;
  const path = await realpath(resolve(root, target));
  return { path, entry: await lstat(path, { bigint: true }) };
}

/** Bind the completed checks to the checkout's actual root and Git entry. */
export async function builtinRepoScope(repo: string): Promise<string | undefined> {
  try {
    const root = await realpath(repo);
    const entry = await lstat(root, { bigint: true });
    const marker = await lstat(join(root, ".git"), { bigint: true });
    const git = await observedGitDirectory(root, marker);
    if (!entry.isDirectory() || !git?.entry.isDirectory()) return undefined;
    if (![entry, marker, git.entry].every((item) => sameIdentity(item, item))) return undefined;
    const identity = [
      "kit-prescan-local/v1",
      root,
      git.path,
      ...[entry, marker, git.entry].flatMap(({ dev, ino, birthtimeNs }) => [dev, ino, birthtimeNs]),
      ...(marker.isFile() ? [marker.size, marker.mtimeNs, marker.ctimeNs] : []),
    ].map(String);
    return createHash("sha256").update(JSON.stringify(identity)).digest("hex");
  } catch {
    return undefined;
  }
}

export async function observeBuiltinPrescanCheck(
  repo: string,
  check: PrescanBuiltinCheckId,
): Promise<{ rows: PrescanFinding[]; covered: boolean }> {
  try {
    const rows = await checks[check](repo);
    return {
      rows: rows?.map((row) => ({ ...row, builtinCheck: check })) ?? [],
      covered: rows !== undefined,
    };
  } catch (error) {
    const status = error instanceof LocalCheckError ? error.status : "unavailable";
    return { rows: [builtinCoverageGap(repo, check, status)], covered: false };
  }
}

export function builtinCoverageGap(
  repo: string,
  check: PrescanBuiltinCheckId,
  status: LocalCheckError["status"],
): PrescanFinding {
  return {
    ...prescanFinding(
      repo,
      "prescan-check-coverage",
      "info",
      `${check} coverage could not be verified`,
    ),
    builtinCheck: check,
    evidenceStatus: status,
    didNotRun: true,
  };
}
