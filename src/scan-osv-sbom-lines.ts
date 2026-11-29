import { scannerRecord } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { locateJsonPathLines } from "./json-property-lines.js";
import type { OsvReport } from "./osv-report.js";
import { reportedSourcePosition, type FindingSource } from "./reported-source-evidence.js";
import { MAX_CYCLONEDX_SBOM_BYTES, readVersionedSbomPurl } from "./scan-sbom-source.js";
import { hasGoJsonKeyAlias, parseJsonObject } from "./utils/json-object.js";

type JsonPath = readonly (string | number)[];
export type OsvSbomLines = {
  file: string;
  reportedFiles: ReadonlySet<string>;
  components: ReadonlyMap<string, number>;
};

const MAX_SBOM_LINE_BYTES = 8 * 1024 * 1024;
// These PURL types map to a single ecosystem in OSV Scanner's SBOM reports.
// Distro types can depend on the namespace and qualifiers.
const ECOSYSTEMS = new Map([
  ["npm", "npm"],
  ["maven", "Maven"],
  ["pypi", "PyPI"],
  ["golang", "Go"],
  ["cargo", "crates.io"],
  ["gem", "RubyGems"],
  ["nuget", "NuGet"],
  ["composer", "Packagist"],
  ["github", "GitHub Actions"],
  ["pub", "Pub"],
  ["hex", "Hex"],
  ["swift", "SwiftURL"],
  ["conan", "ConanCenter"],
  ["cran", "CRAN"],
  ["hackage", "Hackage"],
  ["k8s", "Kubernetes"],
]);

function keyForPackage(ecosystem: string, name: string, version: string): string {
  return JSON.stringify([ecosystem, name, version]);
}

function osvPackageName(type: string, path: string): string {
  const name = path.split("/").filter(Boolean).join("/");
  if (type === "maven") return name.replace(/\/([^/]+)$/, ":$1");
  if (type === "pypi") return name.toLowerCase().replaceAll("_", "-");
  if (type === "golang" || type === "composer" || type === "github") return name.toLowerCase();
  return name;
}

function componentKey({ purl, version }: Record<string, unknown>): string | undefined {
  if (typeof purl !== "string") return undefined;
  const normalized = purl.replace(/^pkg:\/*([a-z][a-z0-9.+-]*)\//i, (_, type: string) => {
    return "pkg:" + type.toLowerCase() + "/";
  });
  const parsed = readVersionedSbomPurl(normalized);
  if (!parsed) return undefined;
  if (version !== undefined && version !== "" && version !== parsed.version) return undefined;
  const ecosystem = ECOSYSTEMS.get(parsed.ecosystem);
  const name = osvPackageName(parsed.ecosystem, parsed.name);
  return ecosystem && name ? keyForPackage(ecosystem, name, parsed.version) : undefined;
}

type ComponentList = { items: unknown[]; path?: JsonPath };

type ComponentInventory = {
  required: Set<string>;
  paths: Map<string, JsonPath | undefined>;
  unsupported: boolean;
};

function recordComponent(inventory: ComponentInventory, key?: string, path?: JsonPath): void {
  if (key) inventory.paths.set(key, inventory.paths.has(key) ? undefined : path);
  // The metadata component identifies the SBOM subject. OSV scans the components list.
  if (!path) return;
  if (key) inventory.required.add(key);
  else inventory.unsupported = true;
}

function componentPaths(bom: Record<string, unknown>): ComponentInventory | undefined {
  const components = bom.components === undefined ? [] : bom.components;
  if (!Array.isArray(components) || hasGoJsonKeyAlias(bom, ["components", "metadata"])) {
    return undefined;
  }
  const pending: ComponentList[] = [{ items: components, path: ["components"] }];
  if (scannerRecord(bom.metadata)) {
    if (hasGoJsonKeyAlias(bom.metadata, ["component"])) return undefined;
    if (scannerRecord(bom.metadata.component)) pending.push({ items: [bom.metadata.component] });
  }
  const inventory: ComponentInventory = {
    required: new Set(),
    paths: new Map(),
    unsupported: false,
  };
  for (const { items, path } of pending) {
    for (const [index, component] of items.entries()) {
      if (
        !scannerRecord(component) ||
        hasGoJsonKeyAlias(component, ["components", "purl", "version"])
      ) {
        return undefined;
      }
      const position = path && [...path, index];
      recordComponent(inventory, componentKey(component), position);
      const nested = component.components;
      if (nested === undefined) continue;
      if (!Array.isArray(nested)) return undefined;
      pending.push({ items: nested, path: position && [...position, "components"] });
    }
  }
  return inventory;
}

export function observeOsvSbomComponents(bytes: Buffer): ComponentInventory | undefined {
  const parsed = parseJsonObject(bytes, MAX_CYCLONEDX_SBOM_BYTES);
  if ("issues" in parsed || parsed.value.bomFormat !== "CycloneDX") return undefined;
  return componentPaths(parsed.value);
}

export function matchesOsvSbomPackages(
  expected: ReadonlySet<string>,
  reported: OsvReport["inventory"],
): boolean {
  const matched = new Set<string>();
  for (const { ecosystem, name, version, reportedRevision } of reported) {
    if (!ecosystem || !version || reportedRevision) return false;
    const key = keyForPackage(ecosystem, name, version);
    if (!expected.has(key)) return false;
    matched.add(key);
  }
  return matched.size === expected.size;
}

/** Map unique package identities to actual component openings in the selected CycloneDX JSON. */
export function osvSbomComponentLines(
  bytes: Buffer,
  paths = observeOsvSbomComponents(bytes)?.paths,
): Map<string, number> | undefined {
  if (!paths || bytes.length > MAX_SBOM_LINE_BYTES) return undefined;
  const unique = [...paths].filter((entry): entry is [string, JsonPath] => entry[1] !== undefined);
  if (unique.length === 0) return undefined;
  const positions = locateJsonPathLines(
    new TextDecoder().decode(bytes),
    unique.map(([, path]) => path),
  );
  const lines = new Map<string, number>();
  for (const [index, [key]] of unique.entries()) {
    const line = positions?.[index];
    if (line !== undefined) lines.set(key, line);
  }
  return lines;
}

export function bindOsvSbomLine(
  finding: SecurityCheckResult,
  witness: OsvSbomLines,
): SecurityCheckResult {
  return bindOsvFindingSource(finding, (source) =>
    locateOsvSourceLine(source, (reportedFile, pkg) => {
      if (!witness.reportedFiles.has(reportedFile)) return undefined;
      return {
        file: witness.file,
        line: witness.components.get(keyForPackage(pkg.ecosystem, pkg.name, pkg.version)),
      };
    }),
  );
}

type OsvVersionedPackage = { ecosystem: string; name: string; version: string };

export function locateOsvSourceLine(
  source: FindingSource,
  locate: (
    reportedFile: string,
    pkg: OsvVersionedPackage,
  ) => { file: string; line: number | undefined } | undefined,
): FindingSource {
  const pkg = source.package;
  if (!pkg?.version || source.evidence.status !== "missing") return source;
  const [first] = source.evidence.reported ?? [];
  if (!first?.file || !first.pattern) return source;
  const location = locate(first.file, { ...pkg, version: pkg.version });
  if (!location) return source;
  const evidence = reportedSourcePosition(location.file, location.line, first.pattern);
  return evidence.status === "located" ? { ...source, evidence } : source;
}

export function bindOsvFindingSource(
  finding: SecurityCheckResult,
  bindSource: (source: FindingSource) => FindingSource,
): SecurityCheckResult {
  if (finding.findingSources?.length !== 1) return finding;
  const [reported] = finding.findingSources;
  const bound = bindSource(reported);
  return bound === reported
    ? finding
    : { ...finding, sourceEvidence: bound.evidence, findingSources: [bound] };
}
