import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { AirGapRefusal } from "./airgap/local-posture.js";
import {
  isOtherScannerFormat,
  reportText,
  scannerEvidence,
  scannerGap,
  scannerRecord,
  type ScannerGap,
  type ScannerReport,
} from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import {
  normalizedPythonPackageName,
  normalizedPythonVersion,
  parseFlatPythonPins,
  type PythonPin,
  type PythonPins,
} from "./python-requirements-inventory.js";
import {
  reportedFindingLabels,
  reportedSourcePosition,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { resolveToolBin } from "./utils/resolveTool.js";

const BASE = { category: "dependency", name: "pip-audit" } as const;

type Affected = (PythonPin & { name: string; advisories: Set<string> })[];

interface PipReport extends ScannerReport {
  affected: Affected;
}

function readVulnerabilities(vulns: unknown[], ids: Set<string>): boolean {
  let valid = true;
  for (const vuln of vulns) {
    if (
      !scannerRecord(vuln) ||
      !reportText(vuln.id) ||
      !Array.isArray(vuln.fix_versions) ||
      !vuln.fix_versions.every((version: unknown) => normalizedPythonVersion(version) !== undefined)
    ) {
      valid = false;
      continue;
    }
    ids.add(vuln.id);
  }
  return valid;
}

function matchDependency(dep: Record<string, unknown>, pins: PythonPins) {
  const name = normalizedPythonPackageName(dep.name);
  const version = normalizedPythonVersion(dep.version);
  if (!name || !version || pins.get(name)?.version !== version || !Array.isArray(dep.vulns))
    return undefined;
  const vulns: unknown[] = dep.vulns;
  return { name, vulns };
}

function readInventory(dependencies: unknown[], pins: PythonPins): PipReport {
  const seen = new Map<string, Set<string>>();
  let partial = false;
  let skipped = false;
  for (const dep of dependencies) {
    if (!scannerRecord(dep)) {
      partial = true;
      continue;
    }
    if (Object.hasOwn(dep, "skip_reason")) {
      skipped = true;
      continue;
    }
    const match = matchDependency(dep, pins);
    if (!match) {
      partial = true;
      continue;
    }
    const { name, vulns } = match;
    const previous = seen.get(name);
    const ids = previous ?? new Set<string>();
    if (!readVulnerabilities(vulns, ids) || previous) partial = true;
    seen.set(name, ids);
  }

  const affected: Affected = [];
  let count = 0;
  for (const [name, pin] of pins) {
    const advisories = seen.get(name);
    if (!advisories?.size) continue;
    affected.push({ name, ...pin, advisories });
    count += advisories.size;
  }
  if (skipped)
    return { count, affected, gap: "partial", note: "pip-audit returned skipped dependencies" };
  if (partial || seen.size !== pins.size)
    return {
      count,
      affected,
      gap: "partial",
      note: "pip-audit report did not match the exact pin inventory or contained invalid records",
    };
  return { count, affected };
}

function readReport(stdout: string, pins: PythonPins): PipReport {
  const empty = { count: 0, affected: [] };
  const malformed = { ...empty, gap: "malformed" } as const;
  if (!stdout.trim()) return { ...empty, gap: "missing", note: "pip-audit produced no report" };
  let doc: unknown;
  try {
    doc = JSON.parse(stdout);
  } catch {
    return malformed;
  }
  if (Array.isArray(doc)) return { ...empty, gap: "unsupported" };
  if (!scannerRecord(doc)) return malformed;
  if (isOtherScannerFormat(doc)) return { ...empty, gap: "unsupported" };
  if (!Array.isArray(doc.dependencies)) return malformed;

  const report = readInventory(doc.dependencies, pins);
  // pip-audit only populates fixes when invoked with --fix.
  if (!Array.isArray(doc.fixes) || doc.fixes.length !== 0)
    return {
      ...report,
      gap: report.count ? "partial" : "malformed",
      note: "pip-audit report did not contain an empty fixes array",
    };
  if (doc.dependencies.length === 0)
    return { ...empty, gap: "missing", note: "pip-audit returned no rows for the declared pins" };
  return report;
}

function evidence(row: SecurityCheckResult, count: number, gap?: ScannerGap): SecurityCheckResult {
  const result = scannerEvidence(row, count, gap);
  // The pip-audit JSON format supplies no severity.
  delete result.severity;
  return result;
}

function unverified(status: ScannerGap["status"], reason: string): SecurityCheckResult {
  return evidence({ ...BASE, status: "warn", detail: "" }, 0, {
    status,
    reason,
    didNotStart: true,
  });
}

function inputChanged(path: string, bytes: Buffer): boolean {
  try {
    const current = readRegularFileBytesIfPresent(path);
    return current === null || !bytes.equals(current);
  } catch {
    return true;
  }
}

function pipFindingSources(affected: Affected, file: string | undefined): FindingSource[] {
  return affected.flatMap(({ name, version, line, advisories }) => {
    const safeName = validatedFindingLabel(name);
    const safeVersion = validatedFindingLabel(version);
    return Array.from(advisories, (advisory) => ({
      ...(safeName && {
        package: {
          ecosystem: "pypi",
          name: safeName,
          ...(safeVersion && { version: safeVersion }),
        },
      }),
      evidence:
        file && validatedFindingLabel(advisory)
          ? reportedSourcePosition(file, line, advisory)
          : reportedFindingLabels(file, advisory),
    }));
  });
}

function classify(report: PipReport, run: ExecResult, stale: boolean): SecurityCheckResult {
  const { count, affected } = report;
  let gap = scannerGap(report, run, { findings: 1 });
  if (!gap && run.ok && count > 0)
    gap = { status: "partial", reason: "pip-audit exit status disagrees with its findings" };
  const row: SecurityCheckResult = {
    ...BASE,
    status: "pass",
    detail: "no known vulnerabilities in declared Python pins",
  };
  if (count > 0) {
    row.status = "fail";
    row.detail = `${count} known ${count === 1 ? "vulnerability" : "vulnerabilities"} in ${affected.length} pinned ${affected.length === 1 ? "package" : "packages"}`;
    row.affected = affected.map(({ name, version }) => ({ name, version }));
    row.findingSources = pipFindingSources(affected, stale ? undefined : "requirements.txt");
    row.hasFindings = true;
  }
  if (!gap && stale) {
    const result = evidence(row, count, {
      status: "partial",
      reason: "requirements.txt changed during the audit",
    });
    return { ...result, evidenceStatus: "stale" };
  }
  return evidence(row, count, gap);
}

function auditEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  // Keep Python startup paths and pip-api's interpreter override out of this invocation.
  for (const key of Object.keys(env)) {
    if (/^(?:PYTHONPATH|PYTHONHOME|PIPAPI_PYTHON_LOCATION)$/i.test(key)) delete env[key];
  }
  return env;
}

async function runAudit(pins: PythonPins, tools: typeof defaultTools): Promise<ExecResult | null> {
  const dir = await mkdtemp(join(tmpdir(), "kit-pip-audit-"));
  try {
    const env = auditEnv();
    const bin = await tools.resolveToolBin("pip-audit", {
      env,
      platform: process.platform,
      // The mise shim version probe also starts Python. Give it the same safe working directory.
      exec: (command, args, options) =>
        tools.execFileNoThrow(
          command,
          args,
          args[0] === "--version" ? { ...options, cwd: dir, env } : options,
        ),
    });
    if (!bin || !isAbsolute(bin)) return null;
    const snapshot = join(dir, "requirements.txt");
    const contents = Array.from(pins, ([name, { version }]) => `${name}==${version}\n`).join("");
    await writeFile(snapshot, contents, { flag: "wx", mode: 0o600 });
    // An explicit cache directory avoids pip-audit's default `pip cache dir` subprocess.
    return await tools.execFileNoThrow(
      bin,
      [
        "-r",
        snapshot,
        "--no-deps",
        "--disable-pip",
        "--format=json",
        "--progress-spinner=off",
        "--cache-dir",
        join(dir, "cache"),
      ],
      { cwd: dir, env, timeout: 30_000, maxBuffer: 8 * 1024 * 1024 },
    );
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

const defaultTools = { resolveToolBin, execFileNoThrow };

export async function checkPipAudit(
  root: string,
  tools = defaultTools,
  refusal?: AirGapRefusal,
): Promise<SecurityCheckResult> {
  const path = resolve(root, "requirements.txt");
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(path);
  } catch {
    return unverified(
      "unavailable",
      "requirements.txt could not be read as a bounded regular file",
    );
  }
  if (bytes === null) return { ...BASE, status: "skip", detail: "no requirements.txt found" };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return unverified("unsupported", "requirements.txt is not valid UTF-8");
  }
  const pins = parseFlatPythonPins(text);
  if (typeof pins === "string") return unverified("unsupported", pins);
  if (pins.size === 0)
    return evidence(
      { ...BASE, status: "pass", detail: "requirements.txt declares no dependencies" },
      0,
    );
  if (refusal) return unverified("unavailable", refusal);

  let run: ExecResult | null;
  try {
    run = await runAudit(pins, tools);
  } catch {
    return unverified("unavailable", "pip-audit could not use its private requirements snapshot");
  }
  if (!run) return unverified("unavailable", "pip-audit is not installed or could not be located");
  return classify(readReport(run.stdout, pins), run, inputChanged(path, bytes));
}
