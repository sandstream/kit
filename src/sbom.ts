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
import type { DeclaredScannerCoverage } from "./adapters/ingest.js";
import type { SecurityCheckResult } from "./security-types.js";
import type { LockPkg } from "./supply-chain.js";
import type { ScanScopeGap } from "./scan-plan.js";
import { isQuantumVulnerable, type CryptoUse } from "./crypto-inventory.js";
import {
  SARIF_REPORTED_SEMGREP_MARKS_PROPERTY,
  type SemgrepReportedMark,
} from "./semgrep-reported-marks.js";

import {
  SARIF_FINDING_SOURCES_PROPERTY,
  SARIF_REPORTED_SOURCES_PROPERTY,
  SARIF_SOURCE_PATTERN_PROPERTY,
} from "./sarif-source-evidence.js";

export interface Component {
  name: string;
  version: string;
  /** CycloneDX component type; defaults to "library" (npm deps). */
  type?: "library" | "application" | "data" | "machine-learning-model";
  /** Package URL; defaults to `pkg:npm/<name>@<version>` when omitted. */
  purl?: string;
  /** Optional provenance note (file path, server command, source) for humans. */
  provenance?: string;
  /** Where an agent component is loaded from when not the project: `user` or `local` (`kit:scope`). */
  scope?: string;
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

/** The CycloneDX 1.6 `algorithmProperties.mode` values; kit's other modes (xts, ocb, siv) are `other`. */
const CDX_MODES = new Set(["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"]);

function cdxMode(mode: string): string {
  const base = mode.startsWith("cfb") ? "cfb" : mode;
  return CDX_MODES.has(base) ? base : "other";
}

const slug = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");

/** One `cryptographic-asset` for every use of the same algorithm; each use is an occurrence. */
function cryptoAsset(group: CryptoUse[]): Record<string, unknown> {
  const u = group[0] as CryptoUse;
  const algorithmProperties = {
    primitive: u.primitive,
    ...(u.mode ? { mode: cdxMode(u.mode) } : {}),
    ...(u.keySize !== undefined ? { parameterSetIdentifier: String(u.keySize) } : {}),
    ...(u.curve ? { curve: u.curve } : {}),
    ...(isQuantumVulnerable(u) ? { nistQuantumSecurityLevel: 0 } : {}),
  };
  return {
    type: "cryptographic-asset",
    "bom-ref": `crypto:${slug(u.algorithm)}:${u.primitive}`,
    name: u.algorithm,
    cryptoProperties: { assetType: "algorithm", algorithmProperties },
    evidence: {
      occurrences: group.map((o) => ({ location: o.file, line: o.line, additionalContext: o.api })),
    },
    properties: [
      { name: "kit:crypto-status", value: u.status },
      ...(u.reason ? [{ name: "kit:crypto-reason", value: u.reason }] : []),
    ],
  };
}

/** CycloneDX 1.6 cryptographic assets from a crypto inventory, one per distinct algorithm. */
function cryptoAssetComponents(uses: CryptoUse[]): Record<string, unknown>[] {
  const groups = new Map<string, CryptoUse[]>();
  for (const u of uses) {
    const key = `${u.algorithm}|${u.primitive}`;
    groups.set(key, [...(groups.get(key) ?? []), u]);
  }
  return [...groups.keys()].sort().map((key) => cryptoAsset(groups.get(key) ?? []));
}

/** Said in every CBOM until CISA publishes the minimum elements and kit checks against them. */
export const CBOM_FORMAT_NOTE =
  "CISA's minimum CBOM elements (EO 14412 section 5(d), due about 2027-03) are not yet published; this format may change";

function componentProperties(c: Component): { name: string; value: string }[] {
  return [
    ...(c.provenance ? [{ name: "kit:provenance", value: c.provenance }] : []),
    ...(c.scope ? [{ name: "kit:scope", value: c.scope }] : []),
  ];
}

/**
 * CycloneDX from library components. With `crypto` (`kit sbom --cbom`) the document is 1.6 and
 * also carries one `cryptographic-asset` per algorithm the project's source names.
 */
export function toCycloneDX(components: Component[], crypto?: CryptoUse[]): unknown {
  const libraries = components.map((c) => ({
    type: c.type ?? "library",
    name: c.name,
    version: c.version,
    purl: purl(c),
    ...(c.provenance || c.scope ? { properties: componentProperties(c) } : {}),
  }));
  if (!crypto)
    return { bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components: libraries };
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: { properties: [{ name: "kit:cbom-format", value: CBOM_FORMAT_NOTE }] },
    components: [...libraries, ...cryptoAssetComponents(crypto)],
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

function sarifResultProperties({ sourceEvidence, findingSources }: SecurityCheckResult) {
  const reported =
    sourceEvidence?.reported ?? (sourceEvidence?.status === "located" ? undefined : []);
  const properties = {
    ...(reported === undefined ? {} : { [SARIF_REPORTED_SOURCES_PROPERTY]: reported }),
    ...(findingSources?.length ? { [SARIF_FINDING_SOURCES_PROPERTY]: findingSources } : {}),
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
  scopeGaps?: readonly ScanScopeGap[],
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
                  ...(pattern === undefined
                    ? {}
                    : { properties: { [SARIF_SOURCE_PATTERN_PROPERTY]: pattern } }),
                })),
              }
            : {}),
        })),
      },
    ],
  };
}
