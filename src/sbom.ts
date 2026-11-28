/**
 * SBOM + SARIF emit (#61) — the emit side of the #48 ingest adapter.
 *
 * - SBOM from the dependency graph (`package-lock.json`) in **CycloneDX** + **SPDX**
 *   (interop + the EU CRA mandate: SBOM legally required Sept 2026 / Dec 2027).
 * - SARIF 2.1.0 from kit's own findings (so `kit scan --sarif` round-trips into the
 *   SARIF/OSV ecosystem the ingest adapter reads).
 *
 * Pure (data → document); fixture-tested. Reuses supply-chain's lockfile parser.
 */
import { createHash } from "node:crypto";
import {
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
  SARIF_SOURCE_PATTERN_PROPERTY,
} from "./sarif-source-evidence.js";
import type { DeclaredScannerCoverage } from "./adapters/ingest.js";
import type { BaselineIssue } from "./baseline.js";
import type { SecurityCheckResult } from "./check-security.js";
import type { LockPkg } from "./supply-chain.js";
import type { ScanScopeGap } from "./scan-plan.js";
import {
  SARIF_REPORTED_SEMGREP_MARKS_PROPERTY,
  type SemgrepReportedMark,
} from "./semgrep-reported-marks.js";

export interface Component {
  name: string;
  version: string;
  /** CycloneDX component type; defaults to "library" (npm deps). */
  type?: "library" | "application" | "data" | "machine-learning-model";
  /** Package URL; defaults to `pkg:npm/<name>@<version>` when omitted. */
  purl?: string;
  /** Optional provenance note (file path, server command, source) for humans. */
  provenance?: string;
}

/** Lock packages → distinct {name, version} components (skips the root + versionless). */
export function lockComponents(lockPkgs: LockPkg[]): Component[] {
  const seen = new Set<string>();
  const out: Component[] = [];
  for (const p of lockPkgs) {
    if (!p.name || !p.version) continue;
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: p.name, version: p.version });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function purl(c: Component): string {
  return c.purl ?? `pkg:npm/${c.name}@${c.version}`;
}

export function toCycloneDX(components: Component[]): unknown {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    components: components.map((c) => ({
      type: c.type ?? "library",
      name: c.name,
      version: c.version,
      purl: purl(c),
      ...(c.provenance ? { properties: [{ name: "kit:provenance", value: c.provenance }] } : {}),
    })),
  };
}

export function toSpdx(components: Component[], name = "kit-sbom"): unknown {
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name,
    packages: components.map((c, i) => ({
      name: c.name,
      SPDXID: `SPDXRef-Package-${i}`,
      versionInfo: c.version,
      downloadLocation: "NOASSERTION",
      externalRefs: [
        { referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl(c) },
      ],
    })),
  };
}

function sarifLevel(sev: SecurityCheckResult["severity"]): "error" | "warning" | "note" {
  return sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note";
}

function sarifResultProperties(finding: SecurityCheckResult) {
  const source = finding.sourceEvidence;
  const findings = finding.findingSources;
  const missingRowSource = source ? source.status !== "located" : !findings?.length;
  const reported = source?.reported ?? (missingRowSource ? [] : undefined);
  const properties = {
    ...(reported === undefined ? {} : { [SARIF_REPORTED_SOURCES_PROPERTY]: reported }),
    ...(findings?.length ? { [SARIF_FINDING_SOURCES_PROPERTY]: findings } : {}),
  };
  return Object.keys(properties).length ? { properties } : {};
}

function sarifResultFingerprint(finding: SecurityCheckResult) {
  if (
    !("fingerprint" in finding) ||
    typeof finding.fingerprint !== "string" ||
    !finding.fingerprint
  )
    return {};
  const digest = createHash("sha256").update(finding.fingerprint).digest("hex");
  return { fingerprints: { "sandstreamKit/finding/v1": digest } };
}

/** kit findings → SARIF 2.1.0 (one run, kit as the tool, rules carry the citation). */
export function toSarif(
  findings: SecurityCheckResult[],
  executionSuccessful?: boolean,
  scannerCoverage?: readonly DeclaredScannerCoverage[],
  {
    scopeGaps,
    baselineIssue,
  }: { scopeGaps?: readonly ScanScopeGap[]; baselineIssue?: BaselineIssue } = {},
  reportedMarks?: readonly SemgrepReportedMark[],
): unknown {
  const rules = [...new Map(findings.map((f) => [f.name, f])).values()].map((f) => ({
    id: f.name,
    name: f.name,
    properties: {
      ...(f.severity
        ? {
            "security-severity": { critical: "9.5", high: "8.0", medium: "5.0", low: "2.0" }[
              f.severity
            ],
          }
        : {}),
      ...(f.rule ? { tags: [f.rule.id], helpUri: f.rule.ref } : {}),
    },
  }));
  const properties = {
    ...(scannerCoverage?.length ? { scannerCoverage } : {}),
    ...(scopeGaps?.length ? { scopeGaps } : {}),
    ...(reportedMarks?.length ? { [SARIF_REPORTED_SEMGREP_MARKS_PROPERTY]: reportedMarks } : {}),
    ...(baselineIssue ? { baselineIssue } : {}),
  };
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: { name: "kit", informationUri: "https://github.com/sandstream/kit", rules },
        },
        ...(Object.keys(properties).length ? { properties } : {}),
        ...(executionSuccessful === undefined ? {} : { invocations: [{ executionSuccessful }] }),
        results: findings.map((f) => ({
          ruleId: f.name,
          ...(f.status === "warn" ? { kind: "review" } : {}),
          level: sarifLevel(f.severity),
          message: { text: f.detail ?? f.name },
          ...sarifResultFingerprint(f),
          ...sarifResultProperties(f),
          ...(f.sourceEvidence?.status === "located"
            ? {
                locations: f.sourceEvidence.locations.map(({ file, line, pattern }) => ({
                  physicalLocation: {
                    artifactLocation: { uri: file },
                    region: { startLine: line },
                  },
                  properties: { [SARIF_SOURCE_PATTERN_PROPERTY]: pattern },
                })),
              }
            : {}),
        })),
      },
    ],
  };
}
