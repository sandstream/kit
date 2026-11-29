import { reportText, scannerRecord } from "./check-scanner-evidence.js";
import { npmLockfileLabel, type npmPackageLines } from "./scan-npm-lock-sources.js";

export type TrivyNpmFindingClaim = { file?: string; key?: string; inventoryLine?: number };
export type NpmLineLookup = ReturnType<typeof npmPackageLines>;

function startLine(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

export function trivyFindingLine(row: Record<string, unknown>): number | undefined {
  const causeLine = scannerRecord(row.CauseMetadata) ? row.CauseMetadata.StartLine : undefined;
  return startLine(row.StartLine ?? causeLine);
}

function npmPackageIdentity(id: unknown, name: unknown, version: unknown): string | undefined {
  return reportText(id) && reportText(name) && reportText(version)
    ? JSON.stringify([id, name, version])
    : undefined;
}

function uniquePackageLine(locations: unknown): number | undefined {
  if (!Array.isArray(locations)) return undefined;
  let onlyLine: number | undefined;
  for (const location of locations) {
    const line = scannerRecord(location) ? startLine(location.StartLine) : undefined;
    if (!line || (onlyLine !== undefined && onlyLine !== line)) return undefined;
    onlyLine = line;
  }
  return onlyLine;
}

export function trivyNpmInventoryLines(result: Record<string, unknown>) {
  const lines = new Map<string, number | undefined>();
  const file = npmLockfileLabel(result.Target);
  if (!file || !Array.isArray(result.Packages)) return lines;
  for (const pkg of result.Packages) {
    if (!scannerRecord(pkg)) continue;
    const identity = npmPackageIdentity(pkg.ID, pkg.Name, pkg.Version);
    if (!identity) continue;
    const sameFile = pkg.FilePath === undefined || npmLockfileLabel(pkg.FilePath) === file;
    const line = sameFile && !lines.has(identity) ? uniquePackageLine(pkg.Locations) : undefined;
    lines.set(identity, line);
  }
  return lines;
}

export function trivyNpmFindingClaim(
  row: Record<string, unknown>,
  result: Record<string, unknown>,
  lines: ReadonlyMap<string, number | undefined>,
): TrivyNpmFindingClaim {
  const directLine = trivyFindingLine(row);
  const file = npmLockfileLabel(result.Target);
  if (!file || !reportText(row.PkgName) || !reportText(row.InstalledVersion)) return {};
  if (row.PkgPath !== undefined && npmLockfileLabel(row.PkgPath) !== file) return {};
  const identity = npmPackageIdentity(row.PkgID, row.PkgName, row.InstalledVersion);
  const inventoryLine = identity === undefined ? undefined : lines.get(identity);
  return {
    file,
    key: JSON.stringify([row.PkgName, row.InstalledVersion]),
    inventoryLine:
      directLine === undefined || directLine === inventoryLine ? inventoryLine : undefined,
  };
}

export function confirmTrivyNpmLine(
  claim: TrivyNpmFindingClaim | undefined,
  packageLines: NpmLineLookup,
): number | undefined {
  if (!claim?.file || !claim.key || !claim.inventoryLine) return undefined;
  const physical = packageLines(claim.file)?.get(claim.key);
  return physical === claim.inventoryLine ? physical : undefined;
}
