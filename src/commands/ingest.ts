import { lstatSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import {
  ingestStrict,
  type DeclaredScannerCoverage,
  type IngestFormat,
  type IngestGap,
} from "../adapters/ingest.js";
import {
  DEPLOYMENT_RECEIPT_MAX_BYTES,
  DEPLOYMENT_REPORT_MAX_BYTES,
  verifyDeploymentEvidence,
  type DeploymentEvidence,
} from "../adapters/deployment-evidence.js";
import { withImportFacts, type AdvisoryPackage } from "../advisory-import-fact.js";
import type { SecurityCheckResult } from "../check-security.js";
import { sanitizeDisplayText } from "../display-text.js";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";
import { c } from "../utils/colors.js";
import { GLOBAL_FLAGS, hasFlag } from "../utils/flags.js";

interface DeploymentReceipt {
  path: string;
  sha256: string;
}

const RECEIPT_FLAG = "--deployment-receipt";
const RECEIPT_PIN_FLAG = "--deployment-receipt-sha256";
const RECEIPT_FLAGS = new Set([RECEIPT_FLAG, RECEIPT_PIN_FLAG]);
const UNBOUND_DEPLOYMENT: DeploymentEvidence = {
  status: "unverified",
  reason: "no-independent-binding",
};
const INCOMPLETE_DEPLOYMENT: DeploymentEvidence = {
  status: "unverified",
  reason: "report-incomplete",
};

function deploymentReceipt(
  flags: ReadonlyMap<string, string>,
): DeploymentReceipt | null | undefined {
  if (flags.size === 0) return undefined;
  const path = flags.get(RECEIPT_FLAG);
  const sha256 = flags.get(RECEIPT_PIN_FLAG);
  return path && sha256 && /^[a-f0-9]{64}$/.test(sha256) ? { path, sha256 } : null;
}

function ingestArguments(args: string[]): {
  jsonMode: boolean;
  positional: string[];
  receipt?: DeploymentReceipt;
} {
  const separator = args.indexOf("--");
  const options = separator < 0 ? args : args.slice(0, separator);
  const jsonMode = hasFlag(options, "--json");
  const positional: string[] = [];
  const receiptFlags = new Map<string, string>();
  for (let i = 0; i < options.length; i++) {
    const token = options[i];
    const equals = token.indexOf("=");
    const flag = equals < 0 ? token : token.slice(0, equals);
    if (token === "--env") {
      i++;
    } else if (RECEIPT_FLAGS.has(flag)) {
      const value = equals < 0 ? options[++i] : token.slice(equals + 1);
      if (!value || value.startsWith("-") || receiptFlags.has(flag))
        return { jsonMode, positional: [] };
      receiptFlags.set(flag, value);
    } else if (token === "--json" || GLOBAL_FLAGS.some((global) => flag === global)) {
      continue;
    } else if (token.startsWith("-")) {
      return { jsonMode, positional: [] };
    } else {
      positional.push(token);
    }
  }
  if (separator >= 0) positional.push(...args.slice(separator + 1));
  const receipt = deploymentReceipt(receiptFlags);
  if (receipt === null) return { jsonMode, positional: [] };
  return { jsonMode, positional, receipt };
}

const FORMATS: readonly string[] = ["sarif", "osv", "cloudflare-audit"];
const isIngestFormat = (value: string | undefined): value is IngestFormat =>
  value !== undefined && FORMATS.includes(value);

/** A finding with every report-supplied text it shows made safe to print. */
function displayFinding<T extends { name: string; detail: string; package?: AdvisoryPackage }>(
  finding: T,
): T {
  const fingerprint = (finding as { fingerprint?: unknown }).fingerprint;
  const shown = {
    ...finding,
    name: sanitizeDisplayText(finding.name),
    detail: sanitizeDisplayText(finding.detail),
    ...(typeof fingerprint === "string" ? { fingerprint: sanitizeDisplayText(fingerprint) } : {}),
  };
  const pkg = finding.package;
  if (!pkg) return shown;
  const name = sanitizeDisplayText(pkg.name);
  const ecosystem = pkg.ecosystem === undefined ? undefined : sanitizeDisplayText(pkg.ecosystem);
  return { ...shown, package: ecosystem === undefined ? { name } : { name, ecosystem } };
}

function reportSuppressionCounts(suppressed?: number, unjustified?: number): void {
  if (suppressed) console.error(`${suppressed} suppressed SARIF result(s) are not counted.`);
  if (unjustified)
    console.error(
      `${unjustified} SARIF result(s) kept because a suppression needs a justification of at least 8 characters.`,
    );
}

/** Bind file bytes to the same regular file observed before and after the read. */
function readEvidenceFile(path: string, maxBytes: number): Buffer | null {
  const observed = lstatSync(path, { bigint: true });
  if (!observed.isFile()) throw new Error("evidence input must be a regular file");
  return readRegularFileBytesIfPresent(path, maxBytes, observed);
}

type ReadReport =
  | { bytes: Buffer; text: string }
  | { gap: "missing" | "unavailable" | "unsupported" | "malformed"; error: string };

const UNAVAILABLE_REPORT = {
  gap: "unavailable",
  error: "could not read report file; check its path and read permissions",
} as const;

function decodeReport(bytes: Buffer): ReadReport {
  try {
    // Preserve a leading BOM so the existing JSON parser applies the same rules.
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    return { bytes, text };
  } catch {
    return { gap: "malformed", error: "scanner report is not valid UTF-8" };
  }
}

function readReport(file: string, pinned: boolean): ReadReport {
  const requested = resolve(process.cwd(), file);
  let observed = false;
  try {
    // An ordinary explicit path can name a symlink. Pinned inputs keep final-link refusal.
    const path = pinned ? requested : realpathSync.native(requested);
    const stat = lstatSync(path, { bigint: true });
    observed = true;
    if (!stat.isFile()) return UNAVAILABLE_REPORT;
    if (stat.size > BigInt(DEPLOYMENT_REPORT_MAX_BYTES)) {
      return {
        gap: "unsupported",
        error: "scanner report exceeds the 16 MiB import limit",
      };
    }
    const bytes = readRegularFileBytesIfPresent(path, DEPLOYMENT_REPORT_MAX_BYTES, stat);
    if (!bytes || (!pinned && realpathSync.native(requested) !== path)) return UNAVAILABLE_REPORT;
    return decodeReport(bytes);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (!observed && (code === "ENOENT" || code === "ENOTDIR")) {
      return { ...UNAVAILABLE_REPORT, gap: "missing" };
    }
    return UNAVAILABLE_REPORT;
  }
}

function checkDeploymentEvidence(
  receipt: DeploymentReceipt | undefined,
  format: IngestFormat,
  report: Buffer,
  incomplete: boolean,
): DeploymentEvidence {
  if (!receipt) return UNBOUND_DEPLOYMENT;
  if (format !== "sarif") return { status: "unverified", reason: "unsupported-format" };
  if (incomplete) return INCOMPLETE_DEPLOYMENT;
  let bytes: Buffer | null;
  try {
    bytes = readEvidenceFile(resolve(process.cwd(), receipt.path), DEPLOYMENT_RECEIPT_MAX_BYTES);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    const reason =
      code === "ENOENT" || code === "ENOTDIR" ? "receipt-missing" : "receipt-unreadable";
    return { status: "unverified", reason };
  }
  return bytes
    ? verifyDeploymentEvidence({
        report,
        receipt: bytes,
        receiptSha256: receipt.sha256,
        now: Date.now(),
      })
    : { status: "unverified", reason: "receipt-missing" };
}

function ingestFailure(
  jsonMode: boolean,
  error: string,
  reportGap?: IngestGap | "unavailable",
  scannerCoverage?: DeclaredScannerCoverage[],
): false {
  if (jsonMode)
    console.log(
      JSON.stringify({
        ok: false,
        error,
        reportGap,
        scannerCoverage,
        ...(reportGap ? { deploymentEvidence: INCOMPLETE_DEPLOYMENT } : {}),
      }),
    );
  console.error(`${c.red}${error}${c.reset}`);
  return false;
}

/** Read a scanner report without storage, scanner execution, or network access. */
export async function cmdIngest(): Promise<boolean> {
  const { jsonMode, positional, receipt } = ingestArguments(process.argv.slice(3));
  const usage =
    "usage: kit ingest <sarif|osv|cloudflare-audit> <file> [--json] " +
    "[--deployment-receipt <file> --deployment-receipt-sha256 <sha256>]";
  const [format, file] = positional;
  if (positional.length !== 2 || !isIngestFormat(format)) return ingestFailure(jsonMode, usage);

  const report = readReport(file, receipt !== undefined && format === "sarif");
  if ("gap" in report) return ingestFailure(jsonMode, report.error, report.gap);
  const { bytes } = report;
  const outcome = ingestStrict(format, report.text);
  const scannerCoverage = outcome.scannerCoverage?.map((scanner) => ({
    ...scanner,
    id: sanitizeDisplayText(scanner.id),
    status: sanitizeDisplayText(scanner.status),
  }));
  if (!outcome.ok)
    return ingestFailure(jsonMode, outcome.reason, outcome.reportGap, scannerCoverage);
  // Report identities stay raw in the parsers. Only the CLI display is sanitized.
  const named = outcome.findings.map(displayFinding);
  // One added fact beside a dependency finding: does this project's source import the package?
  // It is read from the current directory once, and changes no severity, status or order.
  const findings = await withImportFacts(process.cwd(), named);
  const results = findings.reduce((sum, finding) => sum + occurrences(finding), 0);
  const deploymentEvidence = checkDeploymentEvidence(
    receipt,
    format,
    bytes,
    outcome.coverage === "partial" || outcome.reportGap !== undefined,
  );
  const successful = !receipt || deploymentEvidence.status === "bound";
  console.error("External scanner report. Findings do not verify the current account state.");
  if (receipt) {
    console.error(
      deploymentEvidence.status === "bound"
        ? "Pinned deployment observation matched."
        : `Unverified deployment observation (${deploymentEvidence.reason}).`,
    );
  }
  for (const note of outcome.notes ?? []) console.error(note);
  reportSuppressionCounts(outcome.suppressed, outcome.unjustifiedSuppressions);

  if (jsonMode) {
    console.log(
      JSON.stringify(
        {
          count: findings.length,
          // Present only when repeated results collapsed, so `count` stays the finding count.
          ...(results > findings.length ? { results } : {}),
          findings,
          coverage: outcome.coverage,
          reportGap: outcome.reportGap,
          suppressed: outcome.suppressed,
          unjustifiedSuppressions: outcome.unjustifiedSuppressions,
          scannerCoverage,
          deploymentEvidence,
        },
        null,
        2,
      ),
    );
  } else {
    printFindings(format, findings, results);
  }
  return successful;
}

function printFindings(
  format: IngestFormat,
  findings: readonly (SecurityCheckResult & { importFact?: { text: string } })[],
  results: number,
): void {
  console.log(
    `${c.bold}kit ingest${c.reset}  ${c.dim}${format} · ${findings.length} finding(s)${results > findings.length ? ` from ${results} results` : ""}${c.reset}`,
  );
  const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const sorted = [...findings].sort(
    (a, b) => (order[a.severity ?? "low"] ?? 9) - (order[b.severity ?? "low"] ?? 9),
  );
  for (const finding of sorted) printFinding(finding, format);
}

/** How many report results one finding stands for; SARIF duplicates collapse into one finding. */
function occurrences(finding: object): number {
  const n = (finding as { occurrences?: unknown }).occurrences;
  return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 1;
}

function printFinding(
  finding: SecurityCheckResult & { importFact?: { text: string } },
  format: IngestFormat,
): void {
  const severity = finding.severity ?? "low";
  const color =
    severity === "critical" || severity === "high"
      ? c.red
      : severity === "medium"
        ? c.yellow
        : c.dim;
  const citation = finding.rule ? ` ${c.dim}[${finding.rule.id}]${c.reset}` : "";
  const times = occurrences(finding);
  const repeated = times > 1 ? ` ${c.dim}×${times}${c.reset}` : "";
  console.log(
    `  ${color}${severity.toUpperCase().padEnd(8)}${c.reset} ${finding.name}${citation}${repeated}`,
  );
  console.log(`    ${c.dim}${finding.detail}${c.reset}`);
  if (format !== "osv" && finding.sourceEvidence && finding.sourceEvidence.status !== "located")
    console.log(`    ${c.dim}Source location: ${finding.sourceEvidence.status}${c.reset}`);
  if (finding.importFact) console.log(`    ${c.dim}${finding.importFact.text}${c.reset}`);
}
