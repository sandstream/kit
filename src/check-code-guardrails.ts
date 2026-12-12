/** Static code checks for access grants, Dockerfile secrets, disabled guards and padded lines. */
import { closeSync, constants, fstatSync, openSync, readSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { scannerEvidence } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import { falsePositiveMarkSchema } from "./finding-evidence.js";
import { reportedSourcePosition } from "./reported-source-evidence.js";
import { runRequiredInspection } from "./required-security-inspection.js";
import { checkPaddedLines } from "./padded-lines.js";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  "vendor",
  "target",
  // Generated test and build reports. They hold bundled third-party code, often
  // over the size limit, and a skip there must not turn the check into a warning.
  "playwright-report",
  "test-results",
  "blob-report",
  "storybook-static",
  ".turbo",
]);
const MAX_FILES = 20_000;
const MAX_FILE_BYTES = 256 * 1024;
const SOURCE_FILE = /\.(?:[cm]?[jt]sx?|java|cs|go|php)$/i;
const TEST_DIR = /(?:^|\/)(?:tests?|fixtures?|__tests__)\//i;
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const SHELL_FILE = /\.(?:sh|bash|zsh|command)$/i;
const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/i;
const CLOUD_COMMAND = /^(?:(?:sudo|env|if)\s+)*(?:gcloud|aws|az|kubectl|terraform|ufw|iptables)\b/i;
const PUBLIC_FLAG =
  /--member(?:=|\s+)allUsers\b|--ingress(?:=|\s+)all\b|--allow-unauthenticated\b|0\.0\.0\.0\/0(?![\d.])/i;
const SECRET_NAME =
  /(?:^|\s)([A-Za-z_][A-Za-z0-9_]*_(?:PASSWORD|SECRET|TOKEN))\s*=\s*("[^"]*"|'[^']*'|[^\s]+)/gi;

type RuleId = "L2-cloud-public" | "L2-docker-env-secret" | "L2-commented-guard";
interface Hit {
  file: string;
  line: number;
  indicator: string;
}

interface DockerfileReport {
  hits: Hit[];
  errors: string[];
}

type DockerfileInspector = (root: string) => Promise<DockerfileReport | null>;

function suppressed(lines: string[], line: number, rule: RuleId): boolean {
  const marker = new RegExp("\\bkit-ignore\\s+" + rule + ":\\s*(.*)", "i");
  return [lines[line], lines[line - 1]].some((text) => {
    const reason = text?.match(marker)?.[1];
    return reason !== undefined && falsePositiveMarkSchema.safeParse({ reason }).success;
  });
}

function candidates(root: string): { files: string[]; errors: string[] } {
  const files: string[] = [];
  const errors: string[] = [];
  const visit = (dir: string, depth: number) => {
    if (depth > 16 || files.length >= MAX_FILES) {
      errors.push("file or depth limit reached");
      return;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      errors.push(`cannot list ${relative(root, dir) || "."}`);
      return;
    }
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        errors.push("file limit reached");
        break;
      }
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(path, depth + 1);
      } else if (entry.isFile()) {
        const name = relative(root, path).replaceAll("\\", "/");
        if (
          SHELL_FILE.test(name) ||
          WORKFLOW_FILE.test(name) ||
          isInspectedDockerfile(name) ||
          SOURCE_FILE.test(name)
        )
          files.push(name);
      }
    }
  };
  visit(root, 0);
  return { files: files.sort(), errors };
}

function logicalLines(lines: string[]): { text: string; line: number }[] {
  const out: { text: string; line: number }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const first = i;
    let text = lines[i] ?? "";
    while (/\\\s*$/.test(text) && i + 1 < lines.length) {
      text = text.replace(/\\\s*$/, " ") + (lines[++i] ?? "");
    }
    out.push({ text, line: first });
  }
  return out;
}

function scanCloud(lines: string[], file: string, hits: Hit[]): void {
  for (const { text, line } of logicalLines(lines)) {
    const command = text.trim().replace(/^(?:-\s*)?run:\s*/i, "");
    if (/^(?:#|\/\/)/.test(command)) continue;
    for (const part of command.split(/\s*(?:&&|\|\||;|\|)\s*/)) {
      if (!CLOUD_COMMAND.test(part.trim())) continue;
      const flag = PUBLIC_FLAG.exec(part);
      if (flag && !suppressed(lines, line, "L2-cloud-public"))
        hits.push({ file, line: line + 1, indicator: flag[0] });
    }
  }
}

function isLiteral(value: string): boolean {
  const unquoted = value.replace(/^['"]|['"]$/g, "");
  return unquoted.length > 0 && !/\$|\{\{/.test(unquoted);
}

function scanDockerfile(lines: string[], file: string, hits: Hit[]): void {
  for (const { text, line } of logicalLines(lines)) {
    const env = /^\s*ENV\s+(.+)$/i.exec(text);
    if (!env || suppressed(lines, line, "L2-docker-env-secret")) continue;
    const assignments = env[1] ?? "";
    SECRET_NAME.lastIndex = 0;
    for (const match of assignments.matchAll(SECRET_NAME)) {
      if (isLiteral(match[2] ?? "")) hits.push({ file, line: line + 1, indicator: match[1] ?? "" });
    }
    // Docker also permits the old two-argument ENV form.
    const old = /^([A-Za-z_][A-Za-z0-9_]*_(?:PASSWORD|SECRET|TOKEN))\s+(.+)$/i.exec(assignments);
    if (old && !assignments.includes("=") && isLiteral(old[2] ?? ""))
      hits.push({ file, line: line + 1, indicator: old[1] ?? "" });
  }
}

function scanGuards(lines: string[], file: string, hits: Hit[]): void {
  for (let i = 0; i < lines.length; i++) {
    const open = /^\s*if\s*\([^;]*\)\s*\{\s*(.*)$/.exec(lines[i] ?? "");
    if (!open || suppressed(lines, i, "L2-commented-guard")) continue;
    let commentedControl = /^\/\/\s*(?:throw|return)\b/.test((open[1] ?? "").trim());
    let closed = /^\/\/.*\}\s*$/.test((open[1] ?? "").trim());
    let active = false;
    for (let j = i + 1; !closed && j < Math.min(lines.length, i + 16); j++) {
      const body = (lines[j] ?? "").trim();
      if (!body) continue;
      if (/^\}\s*;?$/.test(body)) {
        closed = true;
        break;
      }
      if (/^(?:\/\/|\/\*|\*|\*\/)/.test(body)) {
        if (/^(?:\/\/|\/\*|\*)\s*(?:throw|return)\b/.test(body)) commentedControl = true;
        continue;
      }
      active = true;
      break;
    }
    if (closed && commentedControl && !active)
      hits.push({ file, line: i + 1, indicator: "disabled throw/return" });
  }
}

function result(
  name: string,
  category: "exposure" | "secrets",
  hits: Hit[],
  severity: "high" | "medium",
  pattern: RuleId,
): SecurityCheckResult {
  return hits.length
    ? {
        category,
        name,
        status: "fail",
        severity,
        detail: `${hits.length} finding(s): ${hits
          .slice(0, 5)
          .map((h) => `${h.file}:${h.line} (${h.indicator})`)
          .join(", ")}${hits.length > 5 ? `, +${hits.length - 5} more` : ""}`,
        files: [...new Set(hits.map((h) => h.file))],
        hasFindings: true,
        expectedLocatedFindingCount: hits.length,
        findingSources: hits.map(({ file, line }) => ({
          severity,
          evidence: reportedSourcePosition(file, line, pattern),
        })),
        suggestion:
          "Remove the unsafe setting or add a rule-specific kit-ignore comment with a reason of at least eight characters.",
      }
    : { category, name, status: "pass", detail: "no matching unsafe code pattern" };
}

function readCandidate(path: string, file: string, errors: string[]): string | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch {
    errors.push(`cannot open ${file}`);
    return null;
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      errors.push(`not a regular file: ${file}`);
      return null;
    }
    if (stats.size > MAX_FILE_BYTES) {
      errors.push(`skipped ${file} (over ${MAX_FILE_BYTES / 1024} KB)`);
      return null;
    }
    const buffer = Buffer.alloc(MAX_FILE_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = readSync(fd, buffer, length, buffer.length - length, null);
      if (!read) break;
      length += read;
    }
    if (length > MAX_FILE_BYTES) {
      errors.push(`file grew while scanning: ${file}`);
      return null;
    }
    return buffer.subarray(0, length).toString("utf8");
  } catch {
    errors.push(`cannot read ${file}`);
    return null;
  } finally {
    closeSync(fd);
  }
}

const dockerfileCheck = { name: "literal Dockerfile secret", category: "secrets" } as const;

export function isInspectedDockerfile(path: string): boolean {
  const segments = path.split("/");
  return (
    /^Dockerfile(?:\..+)?$/i.test(segments.pop() ?? "") &&
    !segments.some((segment) => SKIP_DIRS.has(segment))
  );
}

function unscannedDetail(errors: string[]): string {
  return `${errors.length} source path(s) were not scanned: ${errors.slice(0, 3).join(", ")}`;
}

export function dockerfileVerdict(
  report: DockerfileReport,
  walkErrors: string[] = [],
): SecurityCheckResult | null {
  if (!Array.isArray(report.hits) || !Array.isArray(report.errors)) return null;
  const row = result(
    dockerfileCheck.name,
    dockerfileCheck.category,
    report.hits,
    "high",
    "L2-docker-env-secret",
  );
  return withCoverage(row, [...report.errors, ...walkErrors]);
}

type Scan = "cloud" | "docker" | "guards";
const SCANNERS: Record<Scan, (lines: string[], file: string, hits: Hit[]) => void> = {
  cloud: scanCloud,
  docker: scanDockerfile,
  guards: scanGuards,
};

/** The scans that read this file. A file no scan reads is never opened. */
function scansFor(file: string, inlineDocker: boolean): Scan[] {
  const scans: Scan[] = [];
  if (SHELL_FILE.test(file) || WORKFLOW_FILE.test(file)) scans.push("cloud");
  if (inlineDocker && isInspectedDockerfile(file)) scans.push("docker");
  if (SOURCE_FILE.test(file) && !TEST_DIR.test(file) && !TEST_FILE.test(file)) scans.push("guards");
  return scans;
}

/**
 * Read each candidate once and run the scans that apply to it. A file that cannot be read
 * (too large, not regular, unreadable) is charged to the scans that needed it, not to every
 * row: a 300 KB `.tsx` is no reason to call the Dockerfile scan unrun. A walk error (a directory
 * that could not be listed, the file limit) could have hidden input of any kind, so it is charged
 * to all three.
 */
function scanCandidates(root: string, inlineDocker: boolean) {
  const { files, errors: walk } = candidates(root);
  const hits: Record<Scan, Hit[]> = { cloud: [], docker: [], guards: [] };
  const errors: Record<Scan, string[]> = { cloud: [...walk], docker: [...walk], guards: [...walk] };
  for (const file of files) {
    const scans = scansFor(file, inlineDocker);
    if (!scans.length) continue;
    const unread: string[] = [];
    const content = readCandidate(join(root, file), file, unread);
    for (const scan of scans) errors[scan].push(...unread);
    if (content === null) continue;
    const lines = content.split(/\r?\n/);
    for (const scan of scans) SCANNERS[scan](lines, file, hits[scan]);
  }
  return { hits, errors };
}

function withCoverage(row: SecurityCheckResult, errors: string[]): SecurityCheckResult {
  const gap = errors.length
    ? { status: "partial" as const, reason: unscannedDetail(errors) }
    : undefined;
  return scannerEvidence(row, row.expectedLocatedFindingCount ?? 0, gap);
}

/** Scan the supplied project root without invoking shell commands or reading generated trees. */
export async function checkCodeGuardrails(
  root: string,
  inspectDockerfile?: DockerfileInspector | null,
): Promise<SecurityCheckResult[]> {
  const { hits, errors } = scanCandidates(root, inspectDockerfile === undefined);
  const inspection =
    inspectDockerfile === undefined
      ? () => ({ hits: hits.docker, errors: errors.docker })
      : inspectDockerfile && (() => inspectDockerfile(root));
  const dockerVerdict = await runRequiredInspection(
    inspection,
    (report) => dockerfileVerdict(report, inspectDockerfile ? errors.docker : []),
    (failure) => ({
      ...dockerfileCheck,
      status: "fail",
      didNotRun: true,
      detail: `Dockerfile inspection is ${failure.kind}`,
    }),
  );
  return [
    withCoverage(
      result("public cloud command", "exposure", hits.cloud, "high", "L2-cloud-public"),
      errors.cloud,
    ),
    dockerVerdict,
    withCoverage(
      result("commented-out guard", "exposure", hits.guards, "medium", "L2-commented-guard"),
      errors.guards,
    ),
    checkPaddedLines(root),
  ];
}
