import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ingestStrict } from "./adapters/ingest.js";
import { findIacFiles } from "./check-iac-detect.js";
import { scannerObject, scannerRecord } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { observeProjectNpmLockfiles } from "./scan-npm-lock-observation.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import { trivyNpmPackageLines } from "./scan-trivy-npm-observation.js";
import {
  reconcileTrivyNpmSarif,
  trivyFindingKey,
  trivyMinimumScore,
  trivyPackageLabel,
  trivySarifLocation,
  trivySeverityFloor,
} from "./scan-trivy-npm-sarif.js";
import {
  fullTrivyImageId,
  readTrivyReport,
  type TrivyFinding,
  type TrivyMode,
} from "./scan-trivy-report.js";

type Run = (args: string[], cwd: string, limitMs?: number) => Promise<ScannerProcess>;
type Report = ReturnType<typeof readTrivyReport>;

type Conversion = { process?: ScannerProcess; cleanupFailed?: true };

function resultLocations(runs: unknown[]) {
  return runs.flatMap((run) =>
    scannerRecord(run) && Array.isArray(run.results)
      ? run.results.map((row) => trivySarifLocation(row))
      : [],
  );
}

function missingFindings(
  converted: SecurityCheckResult[],
  locations: ReturnType<typeof resultLocations>,
  native: TrivyFinding[],
): TrivyFinding[] {
  const slots = new Map<string, { score: number; line?: number }[]>();
  if (converted.length !== locations.length) return native;
  for (const [index, { name, detail, severity }] of converted.entries()) {
    const label = trivyPackageLabel(detail);
    const { target, line } = locations[index] ?? {};
    const key = trivyFindingKey(name, label, target);
    const scores = slots.get(key) ?? [];
    scores.push({ score: severity ? trivySeverityFloor[severity] : -1, line });
    slots.set(key, scores);
  }
  return [...native]
    .sort((left, right) => Number(Boolean(right.line)) - Number(Boolean(left.line)))
    .filter(({ id, packageLabel, target, line, score, secret }) => {
      if (secret) return true;
      const scores = slots.get(trivyFindingKey("Trivy: " + id, packageLabel, target));
      const floor = trivyMinimumScore(score);
      const match =
        scores
          ?.sort((left, right) => left.score - right.score)
          .findIndex(
            (candidate) =>
              candidate.score >= floor && (line === undefined || candidate.line === line),
          ) ?? -1;
      if (match < 0) return true;
      scores?.splice(match, 1);
      return false;
    });
}

function fallbackRun(findings: TrivyFinding[]) {
  return {
    tool: { driver: { name: "Trivy" } },
    results: findings.map(({ id, level, message, target, line, score }) => ({
      ruleId: id,
      level,
      message: { text: message },
      properties: { "security-severity": score },
      ...(target
        ? {
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: target },
                  ...(line ? { region: { startLine: line } } : {}),
                },
              },
            ],
          }
        : {}),
    })),
  };
}

function conversionEvidence(
  native: ScannerEvidence,
  cleanupFailed: boolean | undefined,
  complete: boolean,
): ScannerEvidence {
  if (cleanupFailed)
    return {
      status: "partial",
      reportGap: "partial",
      reason: "Trivy report workspace cleanup failed",
    };
  if (complete || native.status === "partial") return native;
  return {
    status: "partial",
    reportGap: "partial",
    reason: "Trivy SARIF conversion was incomplete",
  };
}

function readSarifConversion(text: string) {
  const outcome = ingestStrict("sarif", text);
  const doc = outcome.ok ? scannerObject(text) : undefined;
  const runs = Array.isArray(doc?.runs) ? doc.runs : [];
  const readable = outcome.ok && !outcome.coverage;
  return { doc, runs, readable, findings: readable ? outcome.findings : [] };
}

function sarifCoverage(
  converted: ReturnType<typeof readSarifConversion>,
  native: TrivyFinding[],
  mode: TrivyMode,
) {
  const { doc, runs, findings, readable } = converted;
  if (mode !== "trivy-fs") {
    return {
      runs,
      missing: missingFindings(findings, resultLocations(runs), native),
      conflict: false,
      changed: false,
    };
  }
  const npm = reconcileTrivyNpmSarif(runs, native, readable);
  const ordinary =
    npm.changed && readable
      ? readSarifConversion(JSON.stringify({ ...doc, runs: npm.ordinary })).findings
      : findings;
  const missing = missingFindings(
    ordinary,
    resultLocations(npm.ordinary),
    native.filter((finding) => !finding.npm),
  );
  return {
    runs: npm.projected,
    missing: [...missing, ...npm.missing],
    conflict: npm.conflict,
    changed: npm.changed,
  };
}

function recoverSarif(conversion: Conversion, report: Report, mode: TrivyMode) {
  const text = conversion.process?.stdout ?? "";
  const converted = readSarifConversion(text);
  const { runs, missing, conflict, changed } = sarifCoverage(converted, report.findings, mode);
  const { doc, readable } = converted;
  const fallback = missing.length > 0 || !doc ? [fallbackRun(missing)] : [];
  const complete = Boolean(
    conversion.process?.ok && readable && !conflict && !missing.some((finding) => !finding.secret),
  );
  const stdout =
    changed || fallback.length
      ? JSON.stringify({ ...doc, version: "2.1.0", runs: [...runs, ...fallback] })
      : text;
  return {
    stdout,
    evidence: conversionEvidence(report.evidence, conversion.cleanupFailed, complete),
  };
}

function withoutSecretMatches(text: string): string {
  const report = scannerObject(text);
  if (!Array.isArray(report?.Results)) return text;
  let changed = false;
  for (const row of report.Results) {
    if (!scannerRecord(row) || !Object.hasOwn(row, "Secrets")) continue;
    delete row.Secrets;
    changed = true;
  }
  return changed ? JSON.stringify(report) : text;
}

function removeWorkspace(work: string): boolean {
  try {
    rmSync(work, { recursive: true, force: true, maxRetries: 3 });
    return true;
  } catch {
    return false;
  }
}

async function convertReport(text: string, cwd: string, run: Run): Promise<Conversion> {
  let work: string;
  try {
    work = mkdtempSync(join(tmpdir(), "kit-trivy-report-"));
  } catch {
    return {};
  }
  let result: ScannerProcess | undefined;
  try {
    const input = join(work, "report.json");
    writeFileSync(input, withoutSecretMatches(text), { flag: "wx", mode: 0o600 });
    result = await run(["convert", "--ignorefile", "", "--format", "sarif", input], cwd, 15_000);
  } catch {
    result = undefined;
  }
  const cleanupFailed = !removeWorkspace(work);
  return { process: result, ...(cleanupFailed ? { cleanupFailed: true } : {}) };
}

function imageArguments(args: string[], target: string): string[] {
  if (!fullTrivyImageId(target)) return args;
  return [...args.slice(0, -1), "--image-src=docker,containerd,podman", target];
}

function confirmNpmLine(
  finding: TrivyFinding,
  packageLines: ReturnType<typeof trivyNpmPackageLines>,
): TrivyFinding {
  const claim = finding.npm;
  if (!claim?.file || !claim.key || !claim.inventoryLine) return finding;
  const physical = packageLines(claim.file)?.get(claim.key);
  return physical === claim.inventoryLine ? { ...finding, line: physical } : finding;
}

export async function runTrivyWithCoverage(
  cwd: string,
  args: string[],
  mode: TrivyMode,
  run: Run,
  expectedImageId?: string,
): Promise<ScannerProcess> {
  let root: string;
  try {
    root = realpathSync(cwd);
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "Unable to prepare Trivy scan scope",
      noNumericExitStatus: true,
    };
  }
  const target = mode === "trivy-image" ? (args.at(-1) ?? "") : root;
  const invocation =
    mode === "trivy-image"
      ? imageArguments(args, target)
      : args.map((arg) => (arg === "." ? target : arg));
  const expectedConfig = mode === "trivy-config" ? await findIacFiles(root) : [];
  const npmBefore = mode === "trivy-fs" ? await observeProjectNpmLockfiles(root) : undefined;
  const process = await run(invocation, root);
  const report = readTrivyReport(process.stdout, mode, target, root, {
    expectedConfig,
    expectedImageId,
  });
  const converted = report.convertible ? await convertReport(process.stdout, root, run) : {};
  if (npmBefore && report.convertible) {
    const packageLines = trivyNpmPackageLines(root, npmBefore);
    report.findings = report.findings.map((finding) => confirmNpmLine(finding, packageLines));
  }
  return { ...process, ...recoverSarif(converted, report, mode) };
}
