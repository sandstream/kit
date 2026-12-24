import { readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { cloudflareRunFailure } from "../adapters/ingest-cloudflare-audit.js";
import {
  ingestStrict,
  type DeclaredScannerCoverage,
  type IngestFormat,
  type IngestGap,
  type IngestOutcome,
} from "../adapters/ingest.js";
import { withImportFacts, type AdvisoryPackage } from "../advisory-import-fact.js";
import type { SecurityCheckResult } from "../security-types.js";
import { sanitizeDisplayText } from "../display-text.js";
import { c } from "../utils/colors.js";
import { GLOBAL_FLAGS, hasFlag } from "../utils/flags.js";

function ingestArguments(args: string[]): { jsonMode: boolean; positional: string[] } {
  const separator = args.indexOf("--");
  const options = separator < 0 ? args : args.slice(0, separator);
  const jsonMode = hasFlag(options, "--json");
  const positional: string[] = [];
  for (let i = 0; i < options.length; i++) {
    const token = options[i];
    if (token === "--env") {
      i++;
    } else if (
      token === "--json" ||
      GLOBAL_FLAGS.some((flag) => token === flag || token.startsWith(`${flag}=`))
    ) {
      continue;
    } else if (token.startsWith("-")) {
      return { jsonMode, positional: [] };
    } else {
      positional.push(token);
    }
  }
  if (separator >= 0) positional.push(...args.slice(separator + 1));
  return { jsonMode, positional };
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

function reportSuppressionCounts(
  suppressed?: number,
  unjustified?: number,
  inSource?: number,
  informational?: number,
): void {
  if (informational)
    console.error(`${informational} informational SARIF result(s) (level none, unrated).`);
  if (suppressed) console.error(`${suppressed} suppressed SARIF result(s) are not counted.`);
  if (inSource)
    console.error(
      `Warning: ${inSource} SARIF result(s) suppressed by a source comment record no reason and are not counted.`,
    );
  if (unjustified)
    console.error(
      `${unjustified} SARIF result(s) kept because a suppression needs a justification of at least 8 characters.`,
    );
}

/** The file to read: a Cloudflare audit run directory stands for the `findings.json` in it. */
function reportPath(format: IngestFormat, file: string): string {
  const path = resolve(process.cwd(), file);
  if (format !== "cloudflare-audit") return path;
  try {
    return statSync(path).isDirectory() ? join(path, "findings.json") : path;
  } catch {
    return path;
  }
}

/** A file's text, or undefined when it is absent or cannot be read. */
function optionalText(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return undefined;
  }
}

/** Why the Cloudflare run beside this `findings.json` is not complete, or null (other formats). */
function cloudflareRunGap(format: IngestFormat, findingsPath: string): string | null {
  if (format !== "cloudflare-audit") return null;
  const dir = dirname(findingsPath);
  return cloudflareRunFailure(
    optionalText(join(dir, "run-metadata.json")),
    optionalText(join(dir, "coverage-ledger.json")),
  );
}

const FLOOR =
  "The findings below are a floor, not the whole picture: the run did not cover everything. Exit 1.";

/** Read a scanner report without storage, scanner execution, or network access. */
export async function cmdIngest(): Promise<boolean> {
  const { jsonMode, positional } = ingestArguments(process.argv.slice(3));
  const fail = (
    error: string,
    reportGap?: IngestGap | "unavailable",
    scannerCoverage?: DeclaredScannerCoverage[],
  ): false => {
    if (jsonMode) console.log(JSON.stringify({ ok: false, error, reportGap, scannerCoverage }));
    console.error(`${c.red}${error}${c.reset}`);
    return false;
  };
  const usage = "usage: kit ingest <sarif|osv|cloudflare-audit> <file|run-dir> [--json]";
  const [format, file] = positional;
  if (positional.length !== 2 || !isIngestFormat(format)) return fail(usage);

  const path = reportPath(format, file);
  let json: string;
  try {
    json = readFileSync(path, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    const reportGap = code === "ENOENT" || code === "ENOTDIR" ? "missing" : "unavailable";
    return fail("could not read report file; check its path and read permissions", reportGap);
  }
  // A Cloudflare run that does not say it finished fails (exit 1), but what it found is shown.
  const runGap = cloudflareRunGap(format, path);
  const gap = runGap === null ? null : sanitizeDisplayText(runGap);
  const outcome = ingestStrict(format, json);
  const scannerCoverage = outcome.scannerCoverage?.map((scanner) => ({
    ...scanner,
    id: sanitizeDisplayText(scanner.id),
    status: sanitizeDisplayText(scanner.status),
  }));
  if (!outcome.ok)
    return gap ? fail(gap, "partial") : fail(outcome.reason, outcome.reportGap, scannerCoverage);
  // Report identities stay raw in the parsers. Only the CLI display is sanitized.
  const named = outcome.findings.map(displayFinding);
  // One added fact beside a dependency finding: does this project's source import the package?
  // It is read from the current directory once, and changes no severity, status or order.
  const findings = await withImportFacts(process.cwd(), named);
  const results = findings.reduce((sum, finding) => sum + occurrences(finding), 0);
  console.error("External scanner report. Findings do not verify the current account state.");
  if (gap) console.error(`${c.red}${gap}${c.reset}\n${FLOOR}`);
  for (const note of outcome.notes ?? []) console.error(note);
  reportSuppressionCounts(
    outcome.suppressed,
    outcome.unjustifiedSuppressions,
    outcome.inSourceSuppressions,
    outcome.informational,
  );

  if (jsonMode)
    console.log(
      JSON.stringify(jsonReport(findings, results, outcome, scannerCoverage, gap), null, 2),
    );
  else printReport(format, findings, results);
  return gap === null;
}

type ImportedFinding = SecurityCheckResult & { importFact?: { text: string } };

/** The `--json` body. A failed run adds its gap: the findings are a floor and the exit is 1. */
function jsonReport(
  findings: ImportedFinding[],
  results: number,
  outcome: Extract<IngestOutcome, { ok: true }>,
  scannerCoverage: DeclaredScannerCoverage[] | undefined,
  gap: string | null,
): Record<string, unknown> {
  return {
    count: findings.length,
    // Present only when repeated results collapsed, so `count` stays the finding count.
    ...(results > findings.length ? { results } : {}),
    findings,
    coverage: outcome.coverage,
    reportGap: outcome.reportGap,
    informational: outcome.informational,
    suppressed: outcome.suppressed,
    inSourceSuppressions: outcome.inSourceSuppressions,
    unjustifiedSuppressions: outcome.unjustifiedSuppressions,
    scannerCoverage,
    ...(gap ? { ok: false, error: gap, coverage: "partial", reportGap: "partial" } : {}),
  };
}

function printReport(format: IngestFormat, findings: ImportedFinding[], results: number): void {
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
