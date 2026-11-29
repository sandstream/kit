import { basename } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import { osvRegistryLockKind } from "./osv-manifests.js";
import type { OsvReport } from "./osv-report.js";
import {
  normalizedPythonPackageName,
  normalizedPythonVersion,
  parseFlatPythonPins,
} from "./python-requirements-inventory.js";
import { readOsvComposerLockInventory } from "./scan-osv-composer-lock-inventory.js";
import { readOsvGemLockInventory } from "./scan-osv-gem-lock-inventory.js";
import {
  observeOsvProjectLocks,
  osvProjectLockLabel,
  readOsvProjectLock,
  sameOsvProjectRoot,
  type OsvProjectLockPlan,
  type OsvVersionedLockInventory,
  type OsvVersionedLockPackage,
} from "./scan-osv-project-lock-observation.js";
import { readOsvPubLockInventory } from "./scan-osv-pub-lock-inventory.js";

type ReportedPackage = OsvReport["inventory"][number];
type Claim = { path: string; packages: ReportedPackage[]; kind: RegistryLockKind };
type RegistryLockKind = NonNullable<ReturnType<typeof osvRegistryLockKind>>;

function pythonInventory(bytes: Buffer): OsvVersionedLockInventory {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { status: "malformed", reason: "Python requirements are not valid UTF-8" };
  }
  const pins = parseFlatPythonPins(text);
  if (typeof pins === "string") return { status: "unsupported", reason: pins };
  return [...pins].map(([name, { version }]) => ({ name, version }));
}

const contracts = {
  composer: { ecosystem: "Packagist", inventory: readOsvComposerLockInventory },
  gem: { ecosystem: "RubyGems", inventory: readOsvGemLockInventory },
  pub: { ecosystem: "Pub", inventory: readOsvPubLockInventory },
  python: { ecosystem: "PyPI", inventory: pythonInventory },
} as const;

export function observeOsvRegistrySources(
  root: string,
  files: readonly string[],
): OsvProjectLockPlan {
  return observeOsvProjectLocks(
    root,
    files.filter((file) => osvRegistryLockKind(basename(file))),
  );
}

function registryClaims(
  plan: OsvProjectLockPlan,
  report: OsvReport,
): Map<string, Claim> | ScannerGap {
  const claims = new Map<string, Claim>();
  for (const [source, packages] of report.inventoryBySource) {
    const kind = osvRegistryLockKind(basename(source.path));
    if (!kind) continue;
    const file = osvProjectLockLabel(plan, source.path);
    if (!file) return { status: "partial", reason: "OSV reported an unobserved registry lockfile" };
    if (source.type !== "lockfile" || claims.has(file))
      return {
        status: "partial",
        reason: `OSV reported ambiguous coverage for ${sanitizeDisplayText(file)}`,
      };
    claims.set(file, { path: source.path, packages, kind });
  }
  return claims;
}

function packageKey({ name, version, commit }: OsvVersionedLockPackage): string {
  return JSON.stringify([name, version, commit?.toLowerCase()]);
}

function reportedKey(pkg: ReportedPackage, kind: RegistryLockKind): string | undefined {
  if (
    pkg.ecosystem !== contracts[kind].ecosystem ||
    !pkg.version ||
    (pkg.reportedRevision && !pkg.commit)
  )
    return undefined;
  if (kind === "python") {
    const name = normalizedPythonPackageName(pkg.name);
    const version = normalizedPythonVersion(pkg.version);
    return name && version && !pkg.reportedRevision ? packageKey({ name, version }) : undefined;
  }
  return packageKey({ name: pkg.name, version: pkg.version, commit: pkg.commit });
}

function compareRegistryPackages(bytes: Buffer, { kind, packages }: Claim): ScannerGap | undefined {
  const { inventory } = contracts[kind];
  const locked = inventory(bytes);
  if ("status" in locked) return locked;
  const expected = new Set(locked.map(packageKey));
  const reported = new Set(packages.map((pkg) => reportedKey(pkg, kind)));
  if (
    expected.size !== packages.length ||
    reported.size !== packages.length ||
    [...expected].some((key) => !reported.has(key))
  )
    return { status: "partial", reason: "OSV's package inventory does not match this lockfile" };
  return undefined;
}

export function readOsvProjectRegistryCoverage(
  plan: OsvProjectLockPlan | undefined,
  report: OsvReport,
  python: "planned" | "reported" = "planned",
): ScannerGap | undefined {
  if (!plan || report.gap || report.unidentifiedSource) return undefined;
  if (!sameOsvProjectRoot(plan))
    return { status: "partial", reason: "The registry lockfile directory changed during the scan" };
  const claims = registryClaims(plan, report);
  if ("status" in claims) return claims;
  for (const file of plan.files.keys()) {
    const label = sanitizeDisplayText(file);
    const claim = claims.get(file);
    if (!claim && python === "reported" && osvRegistryLockKind(basename(file)) === "python")
      continue;
    if (!claim) return { status: "partial", reason: `OSV did not identify ${label}` };
    const bytes = readOsvProjectLock(plan, file, claim.path);
    if (!bytes)
      return {
        status: "partial",
        reason: `${label} could not be verified or changed during the scan`,
      };
    const gap = compareRegistryPackages(bytes, claim);
    if (gap) return { ...gap, reason: `${label}: ${gap.reason}` };
  }
  return undefined;
}
