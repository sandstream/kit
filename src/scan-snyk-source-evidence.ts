import { posix, resolve, sep } from "node:path";
import { scannerRecord } from "./check-scanner-evidence.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { npmAuditVersion } from "./npm-audit-identity.js";
import {
  reportedFindingLabels,
  reportedSourcePosition,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import {
  indexedSarifEntry,
  sarifSourceEvidence,
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
} from "./sarif-source-evidence.js";
import type { npmPackageLines } from "./scan-npm-lock-sources.js";

type RecordValue = Record<string, unknown>;
type NpmPackage = { name: string; version: string };

export type SnykSourceScope = {
  target: string;
  npmFile?: string;
  vulnerabilities: readonly unknown[];
};

type PackageOptions = Map<string, NpmPackage | undefined>;

function readPackage(row: RecordValue): NpmPackage | undefined {
  const { name, packageName: moduleName, version } = row;
  const installed = moduleName ?? name;
  if (name !== undefined && moduleName !== undefined && name !== moduleName) return undefined;
  if (typeof installed !== "string" || !packageName(installed)) return undefined;
  return typeof version === "string" && npmAuditVersion(version) !== undefined
    ? { name: installed, version }
    : undefined;
}

function packagesById(vulnerabilities: readonly unknown[]): Map<string, PackageOptions> {
  const issues = new Map<string, PackageOptions>();
  for (const row of vulnerabilities) {
    if (!scannerRecord(row) || typeof row.id !== "string") continue;
    const pkg = readPackage(row);
    const options = issues.get(row.id) ?? new Map();
    options.set(pkg ? pkg.name + "@" + pkg.version : "", pkg);
    issues.set(row.id, options);
  }
  return issues;
}

function logicalNames(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((entry) => {
    if (!scannerRecord(entry) || entry.fullyQualifiedName === undefined) return [];
    return [typeof entry.fullyQualifiedName === "string" ? entry.fullyQualifiedName : ""];
  });
}

function selectedPackage(result: RecordValue, options: PackageOptions | undefined) {
  const names = new Set(logicalNames(result.logicalLocations));
  for (const location of Array.isArray(result.locations) ? result.locations : []) {
    if (!scannerRecord(location)) continue;
    for (const name of logicalNames(location.logicalLocations)) names.add(name);
  }
  if (names.size === 0) {
    return {
      pkg: options?.size === 1 ? options.values().next().value : undefined,
      disputed: false,
    };
  }
  const [name] = names;
  const pkg = names.size === 1 ? options?.get(name) : undefined;
  return { pkg, disputed: !pkg };
}

function fileSpelling(value: string): string {
  return value.split(sep).join("/").replace(/^\.\//, "");
}

function matchesFile(root: string, uri: string, file: string): boolean {
  try {
    const candidate = fileSpelling(decodeURI(uri));
    return candidate === file || candidate === fileSpelling(resolve(root, file));
  } catch {
    return false;
  }
}

type Claim = { file?: string; line?: number; pattern?: string };

function claimsAgree(
  claims: Claim[],
  root: string,
  file: string,
  line: number | undefined,
  id: string,
): boolean {
  const manifest = posix.join(posix.dirname(file), "package.json");
  return claims.every((claim) => {
    if (claim.pattern && claim.pattern !== id) return false;
    if (!claim.file || matchesFile(root, claim.file, manifest)) return true;
    if (!matchesFile(root, claim.file, file)) return false;
    return line === undefined || claim.line === undefined || claim.line === line;
  });
}

function canonicalResult(
  raw: RecordValue,
  reported: readonly { file?: string; pattern?: string }[] | undefined,
  file?: string,
  line?: number,
  source?: FindingSource,
): RecordValue {
  const {
    locations: _locations,
    relatedLocations: _related,
    codeFlows: _flows,
    properties,
    ...result
  } = raw;
  const props = scannerRecord(properties) ? { ...properties } : {};
  delete props[SARIF_FINDING_SOURCES_PROPERTY];
  delete props[SARIF_REPORTED_SOURCES_PROPERTY];
  if (reported?.length) props[SARIF_REPORTED_SOURCES_PROPERTY] = reported;
  if (source) props[SARIF_FINDING_SOURCES_PROPERTY] = [source];
  if (file && line !== undefined) {
    result.locations = [
      {
        physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } },
      },
    ];
  }
  if (Object.keys(props).length) result.properties = props;
  return result;
}

function ruleId(run: RecordValue, row: RecordValue): string | undefined {
  const driver = scannerRecord(run.tool) && scannerRecord(run.tool.driver) ? run.tool.driver : {};
  const rule = indexedSarifEntry(driver.rules, row.ruleIndex);
  return validatedFindingLabel(row.ruleId ?? (scannerRecord(rule) ? rule.id : undefined));
}

type RunSource = {
  root: string;
  scope?: SnykSourceScope;
  packages?: Map<string, PackageOptions>;
  lines?: ReadonlyMap<string, number>;
};

function npmSource(
  row: RecordValue,
  id: string,
  context: RunSource,
  claims: Claim[],
  file: string,
) {
  const { pkg, disputed } = selectedPackage(row, context.packages?.get(id));
  const line = pkg && context.lines?.get(JSON.stringify([pkg.name, pkg.version]));
  const evidence =
    line === undefined ? reportedFindingLabels(file, id) : reportedSourcePosition(file, line, id);
  const source = pkg && { package: { ecosystem: "npm", ...pkg }, evidence };
  return {
    result: canonicalResult(row, evidence.reported, file, line, source),
    disputed: disputed || !claimsAgree(claims, context.root, file, line, id),
  };
}

function projectResult(run: RecordValue, row: unknown, context: RunSource) {
  if (!scannerRecord(row)) return { result: row, disputed: false };
  const id = ruleId(run, row);
  const { evidence } = sarifSourceEvidence(row.locations, run.artifacts, id);
  const positions = evidence.status === "located" ? evidence.locations : [];
  const file = context.scope?.npmFile;
  if (file && id) {
    return npmSource(row, id, context, [...positions, ...(evidence.reported ?? [])], file);
  }
  const reported = context.scope
    ? reportedFindingLabels(fileSpelling(context.scope.target), id).reported
    : [...positions.map(({ file, pattern }) => ({ file, pattern })), ...(evidence.reported ?? [])];
  return { result: canonicalResult(row, reported), disputed: false };
}

/** Use the same invocation's target and package evidence before SARIF results are merged. */
export function projectSnykSarif(
  document: RecordValue,
  root: string,
  scopes: readonly SnykSourceScope[] | undefined,
  packageLines: ReturnType<typeof npmPackageLines>,
) {
  let disputed = false;
  if (!Array.isArray(document.runs)) return { document, disputed };
  const runs = document.runs.map((run: unknown, index: number) => {
    if (!scannerRecord(run) || !Array.isArray(run.results)) return run;
    const scope = scopes?.[index];
    const context: RunSource = { root, scope };
    if (scope?.npmFile) {
      context.packages = packagesById(scope.vulnerabilities);
      context.lines = packageLines(scope.npmFile);
    }
    const results = run.results.map((row: unknown) => {
      const projected = projectResult(run, row, context);
      disputed ||= projected.disputed;
      return projected.result;
    });
    return { ...run, results };
  });
  return { document: { ...document, runs }, disputed };
}
