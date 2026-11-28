import { sarifResultReader, type SarifRun } from "./adapters/ingest-sarif.js";
import type { SarifResult } from "./adapters/ingest-sarif-dedupe.js";
import { scannerRecord } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import {
  indexedSarifEntry,
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
} from "./sarif-source-evidence.js";
import { trivyNpmTarget } from "./scan-trivy-npm-observation.js";
import type { TrivyFinding } from "./scan-trivy-report.js";

type RecordValue = Record<string, unknown>;
type Location = { target?: string; line?: number };
type Source = { id?: string; label?: string; location: Location };
type NpmSlot = { finding: TrivyFinding; matched: boolean };

export const trivySeverityFloor = { critical: 9, high: 7, medium: 4, low: 0 } as const;

export function trivyPackageLabel(detail: string): string | undefined {
  return /^Package: [^\n]+\nInstalled Version: [^\n]+\n/.exec(detail)?.[0];
}

function normalizeUri(uri: string): string {
  try {
    return decodeURI(uri).replaceAll("\\", "/");
  } catch {
    return uri;
  }
}

function sarifArtifactUri(artifact: RecordValue, artifacts: unknown): string | undefined {
  const indexed = indexedSarifEntry(artifacts, artifact.index);
  const indexedLocation =
    scannerRecord(indexed) && scannerRecord(indexed.location) ? indexed.location.uri : undefined;
  const uri = artifact.uri ?? indexedLocation;
  return typeof uri === "string" ? normalizeUri(uri) : undefined;
}

export function trivySarifLocation(row: unknown, artifacts?: unknown): Location {
  if (!scannerRecord(row) || !Array.isArray(row.locations)) return {};
  const location = row.locations[0];
  if (!scannerRecord(location) || !scannerRecord(location.physicalLocation)) return {};
  const { artifactLocation: artifact, region } = location.physicalLocation;
  if (!scannerRecord(artifact)) return {};
  const line = scannerRecord(region) ? region.startLine : undefined;
  return {
    target: sarifArtifactUri(artifact, artifacts),
    line: typeof line === "number" ? line : undefined,
  };
}

export function trivyFindingKey(id?: string, label?: string, target?: string): string {
  return JSON.stringify([id, label, target]);
}

function sourceOf(run: RecordValue, result: RecordValue): Source {
  const driver = scannerRecord(run.tool) && scannerRecord(run.tool.driver) ? run.tool.driver : {};
  const rule = indexedSarifEntry(driver.rules, result.ruleIndex);
  const id = result.ruleId ?? (scannerRecord(rule) ? rule.id : undefined);
  const text = scannerRecord(result.message) ? result.message.text : undefined;
  return {
    id: typeof id === "string" ? id : undefined,
    label: typeof text === "string" ? trivyPackageLabel(text) : undefined,
    location: trivySarifLocation(result, run.artifacts),
  };
}

export function trivyMinimumScore(score: string): number {
  return Object.values(trivySeverityFloor).find((floor) => Number(score) >= floor) ?? 0;
}

function exactSource(expected: TrivyFinding, observed: SecurityCheckResult | undefined): boolean {
  if (observed?.status !== "fail" || observed.name !== "Trivy: " + expected.id) return false;
  if (
    !observed.severity ||
    trivySeverityFloor[observed.severity] < trivyMinimumScore(expected.score)
  )
    return false;
  if (observed.findingSources?.length) return false;
  const evidence = observed.sourceEvidence;
  if (expected.line === undefined) return evidence?.status === "missing";
  if (evidence?.status !== "located" || evidence.locations.length !== 1) return false;
  const [position] = evidence.locations;
  return (
    normalizeUri(position.file) === expected.target &&
    position.line === expected.line &&
    position.pattern === expected.id
  );
}

function canonicalLocations(result: RecordValue, file?: string, line?: number): RecordValue {
  const {
    locations: _locations,
    relatedLocations: _related,
    codeFlows: _flows,
    properties,
    ...rest
  } = result;
  const safeProperties = scannerRecord(properties) ? { ...properties } : undefined;
  if (safeProperties) {
    delete safeProperties[SARIF_FINDING_SOURCES_PROPERTY];
    delete safeProperties[SARIF_REPORTED_SOURCES_PROPERTY];
  }
  return {
    ...rest,
    ...(safeProperties && { properties: safeProperties }),
    ...(file && {
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: file },
            ...(line === undefined ? {} : { region: { startLine: line } }),
          },
        },
      ],
    }),
  };
}

function indexFindings(findings: TrivyFinding[]) {
  const npm = new Map<string, NpmSlot>();
  const npmIdentities = new Set<string>();
  const other = new Set<string>();
  for (const finding of findings) {
    const { id, packageLabel, target } = finding;
    const key = trivyFindingKey(id, packageLabel, target);
    if (!finding.npm) {
      other.add(key);
      continue;
    }
    npmIdentities.add(trivyFindingKey(id, packageLabel));
    const prev = npm.get(key)?.finding;
    const strongest = prev && Number(prev.score) > Number(finding.score) ? prev : finding;
    const line = prev && prev.line !== finding.line ? undefined : strongest.line;
    npm.set(key, { finding: { ...strongest, line }, matched: false });
  }
  return { npm, npmIdentities, other };
}

type FindingIndex = ReturnType<typeof indexFindings>;
type ConvertedResult =
  | { kind: "other"; result: unknown }
  | { kind: "npm"; result: RecordValue }
  | { kind: "conflict"; result?: RecordValue };

function projectResult(
  run: RecordValue,
  result: unknown,
  index: FindingIndex,
  read: ReturnType<typeof sarifResultReader> | undefined,
): ConvertedResult {
  if (!scannerRecord(result)) return { kind: "other", result };
  const { id, label, location } = sourceOf(run, result);
  const key = trivyFindingKey(id, label, location.target);
  if (index.other.has(key)) return { kind: "other", result };
  const slot = index.npm.get(key);
  if (!slot) {
    if (index.npmIdentities.has(trivyFindingKey(id, label))) return { kind: "conflict" };
    const file = trivyNpmTarget(location.target);
    return file
      ? { kind: "conflict", result: canonicalLocations(result, file) }
      : { kind: "other", result };
  }
  if (slot.matched || !exactSource(slot.finding, read?.(result as SarifResult))) {
    return { kind: "conflict" };
  }
  slot.matched = true;
  return {
    kind: "npm",
    result: canonicalLocations(result, slot.finding.target, slot.finding.line),
  };
}

export function reconcileTrivyNpmSarif(
  runs: unknown[],
  findings: TrivyFinding[],
  readable: boolean,
) {
  const index = indexFindings(findings);
  const projected: unknown[] = [];
  const ordinary: unknown[] = [];
  let conflict = false;
  let changed = false;
  for (const run of runs) {
    if (!scannerRecord(run) || !Array.isArray(run.results)) {
      projected.push(run);
      ordinary.push(run);
      continue;
    }
    const read = readable ? sarifResultReader(run as SarifRun) : undefined;
    const checked = run.results.map((result) => projectResult(run, result, index, read));
    conflict ||= checked.some(({ kind }) => kind === "conflict");
    changed ||= checked.some(({ kind }) => kind !== "other");
    projected.push({
      ...run,
      results: checked.flatMap(({ result }) => (result === undefined ? [] : [result])),
    });
    ordinary.push({
      ...run,
      results: checked.filter(({ kind }) => kind === "other").map(({ result }) => result),
    });
  }
  const missing = [...index.npm.values()]
    .filter(({ matched }) => !matched)
    .map(({ finding }) => finding);
  return { projected, ordinary, conflict, changed, missing };
}
