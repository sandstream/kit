import { lstatSync, mkdtempSync, realpathSync, rmSync, statSync, type BigIntStats } from "node:fs";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import { reportText, scannerObject, scannerRecord } from "./check-scanner-evidence.js";
import { locateJsonPropertyLines } from "./json-property-lines.js";
import { validatedFindingFile } from "./reported-source-evidence.js";
import { grypeLegacyNpmLockLines } from "./scan-grype-npm-lines.js";
import {
  matchesNpmLockObservation,
  observeProjectNpmLockfiles,
  type NpmLockObservation,
} from "./scan-npm-lock-observation.js";
import type { InventoryFinding, ScannerEvidence, ScannerProcess } from "./scan-result.js";
import {
  matchesSbomFile,
  observedSbomBytes,
  readVersionedSbomPurl,
  sameSbom,
  sbomFileLabel,
  sbomSnapshot,
  type SbomSnapshot,
} from "./scan-sbom-source.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

function inside(root: string, name: string): boolean {
  const path = relative(root, name);
  return path !== "" && path !== ".." && !path.startsWith(".." + sep) && !isAbsolute(path);
}

function scopedFile(root: string, path: string): boolean {
  if (!inside(root, path)) return false;
  try {
    return inside(root, realpathSync(path)) && statSync(path).isFile();
  } catch {
    return false;
  }
}

function scopedLocation(root: string, path: unknown): string | undefined {
  if (typeof path !== "string" || !path.startsWith("/") || path.includes("\\")) return undefined;
  const parts = path.slice(1).split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) return undefined;
  return scopedFile(root, join(root, ...parts)) ? parts.join("/") : undefined;
}

function isLocation(property: unknown): property is Record<string, unknown> {
  return (
    scannerRecord(property) &&
    typeof property.name === "string" &&
    /^syft:location:\d+:path$/.test(property.name)
  );
}

function packageUrl(url: unknown, name: string, version: string) {
  const parsed = readVersionedSbomPurl(url);
  if (!parsed || parsed.version !== version) return undefined;
  const lowerName = parsed.name.toLowerCase();
  const expectedName = name.toLowerCase();
  if (lowerName !== expectedName && !lowerName.endsWith("/" + expectedName)) return undefined;
  return { ecosystem: parsed.ecosystem, name: parsed.name };
}

type PackageIdentity = { name: string; version: string; sourceFiles: string[]; npmName?: string };
type ScopedPackages = ReadonlyMap<string, PackageIdentity>;

function readPackage(
  component: Record<string, unknown>,
  root: string,
): [string, PackageIdentity] | undefined {
  const { name, version, purl, properties } = component;
  const reference = component["bom-ref"];
  if (
    typeof name !== "string" ||
    !name ||
    typeof version !== "string" ||
    typeof reference !== "string" ||
    !reference ||
    !Array.isArray(properties)
  )
    return undefined;
  const url = packageUrl(purl, name, version);
  if (!url) return undefined;
  const locations = properties.filter(isLocation).map(({ value }) => scopedLocation(root, value));
  if (!locations.length || locations.some((file) => file === undefined)) return undefined;
  const sourceFiles = [
    ...new Set(locations.map(validatedFindingFile).filter((file) => file !== undefined)),
  ];
  return [
    reference,
    { name, version, sourceFiles, ...(url.ecosystem === "npm" && { npmName: url.name }) },
  ];
}

function readScopedPackages(components: unknown, root: string): ScopedPackages | undefined {
  if (!Array.isArray(components)) return undefined;
  const packages = new Map<string, PackageIdentity>();
  for (const component of components) {
    if (!scannerRecord(component)) return undefined;
    if (component.type === "file") {
      if (
        typeof component.name !== "string" ||
        !isAbsolute(component.name) ||
        !scopedFile(root, component.name)
      )
        return undefined;
      continue;
    }
    if (
      component.type !== "library" &&
      component.type !== "application" &&
      component.type !== "framework" &&
      component.type !== "operating-system"
    )
      return undefined;
    const entry = readPackage(component, root);
    if (!entry || packages.has(entry[0])) return undefined;
    packages.set(...entry);
  }
  return packages;
}

const npmName = /^(?:@[\w.-]+\/)?[\w.~-]+$/u;

function lockPackageIdentity(path: string, entry: unknown): string | undefined {
  if (!scannerRecord(entry) || !reportText(entry.version)) return undefined;
  if (entry.link !== undefined && entry.link !== false) return undefined;
  if (path.includes("\\") || path.split("/").some((part) => !part || part === "." || part === ".."))
    return undefined;
  const installed = /(?:^|\/)node_modules\/((?:@[\w.-]+\/)?[\w.~-]+)$/u.exec(path)?.[1];
  if (!installed) return undefined;
  const name = entry.name === undefined ? installed : entry.name;
  return typeof name === "string" && npmName.test(name)
    ? JSON.stringify([name, entry.version])
    : undefined;
}

type ReadNpmLock = { bytes: Buffer; stat: BigIntStats };
type NpmLockObservations = ReadonlyMap<string, NpmLockObservation>;

function npmLockPositions({ bytes, stat }: ReadNpmLock, before: NpmLockObservation | undefined) {
  if (before && !matchesNpmLockObservation(before, stat, bytes)) return undefined;
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const lock = scannerObject(text);
  if (lock?.lockfileVersion === 1) {
    return before && grypeLegacyNpmLockLines(bytes);
  }
  return modernNpmLockPositions(lock, text);
}

function modernNpmLockPositions(lock: Record<string, unknown> | undefined, text: string) {
  if (lock?.lockfileVersion !== 2 && lock?.lockfileVersion !== 3) return undefined;
  const packages = lock.packages;
  if (!scannerRecord(packages) || !scannerRecord(packages[""])) return undefined;
  const positions = locateJsonPropertyLines(text, ["packages"])?.get("packages");
  if (!positions) return undefined;
  const result = new Map<string, number | undefined>();
  for (const [path, entry] of Object.entries(packages)) {
    const key = lockPackageIdentity(path, entry);
    if (!key) continue;
    result.set(key, result.has(key) ? undefined : positions.get(path));
  }
  return result;
}

function readNpmLockfile(root: string, file: string, limit: number): ReadNpmLock | undefined {
  if (!["package-lock.json", "npm-shrinkwrap.json"].includes(basename(file))) return undefined;
  const path = join(root, file);
  const stat = lstatSync(path, { bigint: true });
  if (realpathSync(path) !== path) return undefined;
  const bytes = readRegularFileBytesIfPresent(path, limit, stat);
  return bytes && realpathSync(path) === path ? { bytes, stat } : undefined;
}

function npmPackagePositions(root: string, before: NpmLockObservations | undefined) {
  const cache = new Map<string, ReturnType<typeof npmLockPositions>>();
  const maxFile = 8 * 1024 * 1024;
  let remainingBytes = 8 * maxFile;
  const read = (file: string) => {
    if (remainingBytes <= 0) return undefined;
    try {
      const lock = readNpmLockfile(root, file, Math.min(remainingBytes, maxFile));
      if (!lock) return undefined;
      remainingBytes -= lock.bytes.length;
      return npmLockPositions(lock, before?.get(file));
    } catch {
      return undefined;
    }
  };
  return (pkg: PackageIdentity) => {
    if (!pkg.npmName) return [];
    const key = JSON.stringify([pkg.npmName, pkg.version]);
    return pkg.sourceFiles.flatMap((file) => {
      if (!cache.has(file)) cache.set(file, read(file));
      const line = cache.get(file)?.get(key);
      return line === undefined ? [] : [{ file, line }];
    });
  };
}

function reportedFindings(
  value: unknown,
  packages: ScopedPackages,
  root: string,
  before: NpmLockObservations | undefined,
): InventoryFinding[] | undefined {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return undefined;
  const findings = new Map<string, InventoryFinding>();
  const packagePositions = npmPackagePositions(root, before);
  for (const entry of value) {
    if (
      !scannerRecord(entry) ||
      typeof entry.id !== "string" ||
      !entry.id ||
      !Array.isArray(entry.affects) ||
      entry.affects.length === 0
    )
      return undefined;
    for (const affected of entry.affects) {
      if (!scannerRecord(affected) || typeof affected.ref !== "string") return undefined;
      const pkg = packages.get(affected.ref);
      if (!pkg) return undefined;
      const positions = packagePositions(pkg);
      findings.set(JSON.stringify([entry.id, affected.ref]), {
        name: `grype: ${entry.id}-${pkg.name}`,
        packageName: pkg.name,
        version: pkg.version,
        sourceFiles: pkg.sourceFiles,
        ...(positions.length && { sourcePositions: positions }),
      });
    }
  }
  return [...findings.values()];
}

function scopeMatches(read: Record<string, unknown>, root: string): boolean {
  if (!scannerRecord(read.metadata) || !scannerRecord(read.metadata.component)) return false;
  if (read.metadata.component.name !== root || read.metadata.component.type !== "file")
    return false;
  const tools = read.metadata.tools;
  return (
    scannerRecord(tools) &&
    Array.isArray(tools.components) &&
    tools.components.some((item) => scannerRecord(item) && item.name === "grype")
  );
}

export function readGrypeDirectoryCoverage(
  text: string | null,
  root: string,
  before?: NpmLockObservations,
): ScannerEvidence {
  if (text === null)
    return {
      status: "partial",
      reportGap: "missing",
      reason: "Grype package inventory is missing",
    };
  const read = scannerObject(text);
  if (
    read?.bomFormat !== "CycloneDX" ||
    typeof read.specVersion !== "string" ||
    !scopeMatches(read, root)
  )
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "Grype inventory does not identify the scanned directory",
    };
  if (!["1.6", "1.7"].includes(read.specVersion))
    return {
      status: "partial",
      reportGap: "unsupported",
      reason: "Grype inventory uses an unsupported CycloneDX version",
    };
  const packages = readScopedPackages(read.components === undefined ? [] : read.components, root);
  if (!packages)
    return {
      status: "partial",
      reportGap: "partial",
      reason: "Grype inventory contains unreadable or out-of-scope components",
    };
  const requiredFindings = reportedFindings(read.vulnerabilities, packages, root, before);
  if (!requiredFindings)
    return {
      status: "partial",
      reportGap: "partial",
      reason: "Grype inventory contains unbound vulnerabilities",
    };
  return packages.size === 0
    ? {
        status: "not-applicable",
        reason: "Grype reported no packages within the scanned directory",
      }
    : {
        status: "complete",
        packageCount: packages.size,
        ...(requiredFindings.length ? { requiredFindings } : {}),
      };
}

function fileEvidence(
  report: string,
  parse: (text: string | null) => ScannerEvidence,
): ScannerEvidence {
  try {
    const bytes = readRegularFileBytesIfPresent(report);
    const text = bytes && new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return parse(text);
  } catch {
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "Grype package inventory could not be read",
    };
  }
}

type RunGrype = (args: string[], cwd: string) => Promise<ScannerProcess>;
type LoadEvidence = (report: string) => ScannerEvidence | Promise<ScannerEvidence>;

async function runGrypeWithReport(
  root: string,
  args: string[],
  run: RunGrype,
  format: string,
  load: LoadEvidence,
): Promise<ScannerProcess> {
  let work: string;
  try {
    work = mkdtempSync(join(tmpdir(), "kit-grype-coverage-"));
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "Unable to prepare Grype coverage workspace",
      noNumericExitStatus: true,
    };
  }
  let process: ScannerProcess;
  let cleanupFailed = false;
  try {
    const report = join(work, "scope.json");
    process = await run([...args, "-o", format + "=" + report], root);
    process = { ...process, evidence: await load(report) };
  } finally {
    try {
      rmSync(work, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      cleanupFailed = true;
    }
  }
  return cleanupFailed
    ? {
        ...process,
        evidence: {
          status: "partial",
          reportGap: "partial",
          reason: "Grype inventory workspace cleanup failed",
        },
      }
    : process;
}

export async function runGrypeDirectory(
  cwd: string,
  args: string[],
  run: RunGrype,
): Promise<ScannerProcess> {
  let root: string;
  try {
    root = realpathSync(cwd);
  } catch {
    return {
      ok: false,
      stdout: "",
      stderr: "Unable to prepare Grype directory scope",
      noNumericExitStatus: true,
    };
  }
  const before = await observeProjectNpmLockfiles(root);
  return runGrypeWithReport(
    root,
    ["dir:" + root, ...args.slice(1)],
    run,
    "cyclonedx-json",
    (report) => fileEvidence(report, (text) => readGrypeDirectoryCoverage(text, root, before)),
  );
}

type SbomPosition = NonNullable<InventoryFinding["sourcePositions"]>[number];

function sbomReferenceCounts(bom: Record<string, unknown>, components: unknown[]) {
  const pending: unknown[] = [...components];
  if (scannerRecord(bom.metadata)) pending.push(bom.metadata.component);
  const counts = new Map<string, number>();
  for (const component of pending) {
    if (!scannerRecord(component)) continue;
    const reference = component["bom-ref"];
    if (reportText(reference)) counts.set(reference, (counts.get(reference) ?? 0) + 1);
    if (Array.isArray(component.components)) {
      for (const nested of component.components) pending.push(nested);
    }
  }
  return counts;
}

function sbomPackageKey(id: unknown, purl: unknown, name: unknown, version: unknown) {
  if (!reportText(id) || !reportText(name) || !reportText(version)) return undefined;
  return packageUrl(purl, name, version) ? JSON.stringify([id, purl, name, version]) : undefined;
}

function sbomComponentPositions(
  bytes: Buffer,
  file: string,
): Map<string, SbomPosition> | undefined {
  let body: string;
  try {
    body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
  const bom = scannerObject(body);
  if (bom?.bomFormat !== "CycloneDX" || !Array.isArray(bom.components)) return undefined;
  const positions = locateJsonPropertyLines(body, ["components"], {
    includeArrayObjects: true,
  })?.get("components");
  if (!positions) return undefined;
  const counts = sbomReferenceCounts(bom, bom.components);
  const located = new Map<string, SbomPosition>();
  for (const [index, component] of bom.components.entries()) {
    if (!scannerRecord(component)) continue;
    const id = component["bom-ref"];
    if (typeof id !== "string" || counts.get(id) !== 1) continue;
    const key = sbomPackageKey(id, component.purl, component.name, component.version);
    const line = positions.get(String(index));
    if (key && line !== undefined) located.set(key, { file, line });
  }
  return located;
}

function nativeMatch(
  value: unknown,
  positions: ReadonlyMap<string, SbomPosition> | undefined,
): InventoryFinding | undefined {
  if (
    !scannerRecord(value) ||
    !scannerRecord(value.vulnerability) ||
    !scannerRecord(value.artifact)
  )
    return undefined;
  const { id: componentId, purl, name, version } = value.artifact;
  const { id } = value.vulnerability;
  if (!reportText(name) || !reportText(version) || !reportText(id)) return undefined;
  const key = sbomPackageKey(componentId, purl, name, version);
  const position = key === undefined ? undefined : positions?.get(key);
  return {
    name: `grype: ${id}-${name}`,
    packageName: name,
    version,
    // The component belongs to the scan input. Scanner-reported package files stay unbound.
    sourceFiles: [],
    ...(position && { sourcePositions: [position] }),
  };
}

function readGrypeSbomCoverage(
  text: string | null,
  cwd: string,
  expected: string,
  before: SbomSnapshot,
  positions: ReadonlyMap<string, SbomPosition> | undefined,
): ScannerEvidence {
  if (text === null)
    return {
      status: "partial",
      reportGap: "missing",
      reason: "Grype did not report a scanned SBOM",
    };
  const report = scannerObject(text);
  if (!report || !Array.isArray(report.matches) || !scannerRecord(report.source))
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "Grype supplied an invalid SBOM report",
    };
  const { type, target } = report.source;
  if (
    type !== "sbom-file" ||
    !reportText(target) ||
    !matchesSbomFile(cwd, expected, before, target)
  )
    return {
      status: "partial",
      reportGap: "partial",
      reason: "Grype reported a source other than the planned SBOM",
    };
  const requiredFindings = report.matches.map((value) => nativeMatch(value, positions));
  if (!requiredFindings.every((match) => match !== undefined))
    return {
      status: "partial",
      reportGap: "partial",
      reason: "Grype supplied unreadable SBOM matches",
    };
  return {
    status: "complete",
    fileCount: 1,
    targetFiles: [relative(cwd, expected)],
    requiredFindings,
  };
}

export async function runGrypeSbom(
  cwd: string,
  args: string[],
  run: RunGrype,
): Promise<ScannerProcess> {
  const input = args[0]?.startsWith("sbom:") ? args[0].slice(5) : "";
  const expected = resolve(cwd, input);
  const before = input ? await sbomSnapshot(expected) : undefined;
  if (!before || !matchesSbomFile(cwd, expected, before, input))
    return {
      ok: false,
      stdout: "",
      stderr: "Grype could not open the planned SBOM",
      evidence: {
        status: "partial",
        reportGap: "missing",
        reason: "Grype could not open the planned SBOM",
      },
    };
  const file = sbomFileLabel(cwd, expected, before);
  const bytes = file ? observedSbomBytes(expected, before) : undefined;
  return runGrypeWithReport(cwd, args, run, "json", async (report) => {
    if (
      !sameSbom(before, await sbomSnapshot(expected)) ||
      (bytes && !observedSbomBytes(expected, before)?.equals(bytes))
    )
      return {
        status: "partial",
        reportGap: "partial",
        reason: "Grype's planned SBOM changed during the scan",
      };
    const positions = file && bytes ? sbomComponentPositions(bytes, file) : undefined;
    return fileEvidence(report, (text) =>
      readGrypeSbomCoverage(text, cwd, expected, before, positions),
    );
  });
}
