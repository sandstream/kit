import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { sanitizeDisplayText } from "./display-text.js";
import type { OsvReport } from "./osv-report.js";
import {
  osvGoIdentityKey,
  readOsvGoModInventory,
  readOsvGoSumInventory,
  readOsvGoWorkInventory,
} from "./scan-osv-go-mod-inventory.js";
import {
  matchesOsvProjectLock,
  observeOsvProjectLocks,
  osvProjectLockLabel,
  readOsvProjectLock,
  remainsMissingOsvProjectLock,
  sameOsvProjectRoot,
  type OsvProjectLockPlan,
} from "./scan-osv-project-lock-observation.js";

type GoModInventory = ReturnType<typeof readOsvGoModInventory>;
type VerifiedGoModInventory = Exclude<GoModInventory, ScannerGap>;
type GoPlan = {
  mods: OsvProjectLockPlan;
  sidecars: OsvProjectLockPlan;
  moduleInventories: ReadonlyMap<string, GoModInventory>;
  workspaces: ReadonlySet<string>;
};
type GoSourceClaim = { path: string; packages: OsvReport["inventory"] };

function goSourceName(path: string): string {
  const name = basename(path);
  return process.platform === "win32" ? name.toLowerCase() : name;
}

function planModuleInputs(mods: OsvProjectLockPlan) {
  const moduleInventories = new Map<string, GoModInventory>();
  const sums = new Set<string>();
  const workspaces = new Set<string>();
  for (const file of mods.files.keys()) {
    const bytes = readOsvProjectLock(mods, file);
    if (!bytes) continue;
    const inventory = readOsvGoModInventory(bytes);
    moduleInventories.set(file, inventory);
    if (!("status" in inventory) && inventory.includeGoSum) sums.add(join(dirname(file), "go.sum"));
    let dir = dirname(file);
    while (dir !== ".") {
      workspaces.add(join(dir, "go.work"));
      dir = dirname(dir);
    }
    workspaces.add("go.work");
  }
  return { moduleInventories, sums, workspaces };
}

export function observeOsvGoSources(root: string, files: readonly string[]): GoPlan {
  const mods = observeOsvProjectLocks(
    root,
    files.filter((file) => goSourceName(file) === "go.mod"),
  );
  const { moduleInventories, sums, workspaces } = planModuleInputs(mods);
  const sidecars = observeOsvProjectLocks(root, [...sums, ...workspaces]);
  return { mods, sidecars, moduleInventories, workspaces };
}

function goClaims(plan: GoPlan, report: OsvReport): Map<string, GoSourceClaim> | ScannerGap {
  const claims = new Map<string, GoSourceClaim>();
  for (const [source, packages] of report.inventoryBySource) {
    const name = goSourceName(source.path);
    if (name !== "go.mod" && name !== "go.sum") continue;
    const locked = name === "go.mod" ? plan.mods : plan.sidecars;
    const file = osvProjectLockLabel(locked, source.path);
    if (!file) return { status: "partial", reason: `OSV reported an unobserved ${name}` };
    if (source.type !== "lockfile" || claims.has(file))
      return {
        status: "partial",
        reason: `OSV reported ambiguous coverage for ${sanitizeDisplayText(file)}`,
      };
    claims.set(file, { path: source.path, packages });
  }
  return claims;
}

function workspaceMemberDependency(members: VerifiedGoModInventory[]): ScannerGap | undefined {
  const names = new Set(members.map(({ modulePath }) => modulePath));
  for (const { requiredModulePaths } of members) {
    for (const requirement of requiredModulePaths) {
      if (names.has(requirement))
        return {
          status: "unsupported",
          reason: "A versioned Go requirement refers to a local workspace member",
        };
    }
  }
  return undefined;
}

function inspectGoWorkspace(plan: GoPlan, file: string, resolved: Buffer): ScannerGap | undefined {
  const workspace = readOsvGoWorkInventory(resolved);
  if ("status" in workspace) return workspace;
  if (workspace.hasOverrides)
    return { status: "unsupported", reason: "OSV does not verify Go workspace replacements" };
  const base = resolve(plan.mods.root, dirname(file));
  const members: VerifiedGoModInventory[] = [];
  for (const use of workspace.uses) {
    const member = isAbsolute(use) ? use + sep + "go.mod" : base + sep + use + sep + "go.mod";
    const planned = osvProjectLockLabel(plan.mods, member);
    if (!planned || !matchesOsvProjectLock(plan.mods, planned, member))
      return {
        status: "unsupported",
        reason: "A Go workspace member was outside the verified sources",
      };
    const inventory = plan.moduleInventories.get(planned);
    if (inventory && !("status" in inventory)) members.push(inventory);
  }
  return workspaceMemberDependency(members);
}

function readWorkspaceGap(plan: GoPlan): ScannerGap | undefined {
  for (const file of plan.workspaces) {
    if (remainsMissingOsvProjectLock(plan.sidecars, file)) continue;
    const bytes = readOsvProjectLock(plan.sidecars, file);
    const gap = bytes ? inspectGoWorkspace(plan, file, bytes) : unverifiedFile;
    if (gap) return forFile(file, gap);
  }
  return undefined;
}

const unverifiedFile: ScannerGap = {
  status: "partial",
  reason: "the source could not be verified or changed during the scan",
};

function forFile(file: string, gap: ScannerGap): ScannerGap {
  return { ...gap, reason: `${sanitizeDisplayText(file)}: ${gap.reason}` };
}

function compareGoPackages(
  expected: ReadonlySet<string>,
  claim: GoSourceClaim | undefined,
  stdlibVersion?: string,
): ScannerGap | undefined {
  const keys = new Set<string>();
  for (const pkg of claim?.packages ?? []) {
    if (pkg.ecosystem !== "Go" || pkg.reportedRevision || !pkg.version)
      return { status: "partial", reason: "OSV reported an unverified Go package identity" };
    if (pkg.name === "stdlib" && pkg.version === stdlibVersion) continue;
    const key = osvGoIdentityKey(pkg.name, pkg.version);
    if (!key || !expected.has(key))
      return { status: "partial", reason: "OSV reported a Go package version outside this source" };
    keys.add(key);
  }
  if (keys.size !== expected.size)
    return { status: "partial", reason: "OSV omitted Go package versions from this source" };
  return undefined;
}

function verifyGoSum(
  plan: GoPlan,
  mod: string,
  moduleKeys: ReadonlySet<string>,
  claims: ReadonlyMap<string, GoSourceClaim>,
): ScannerGap | undefined {
  const file = join(dirname(mod), "go.sum");
  const claim = claims.get(file);
  const bytes = readOsvProjectLock(plan.sidecars, file, claim?.path);
  if (!bytes) return forFile(file, unverifiedFile);
  const sum = readOsvGoSumInventory(bytes);
  if ("status" in sum) return forFile(file, sum);
  const expected = new Set([...sum.keys].filter((key) => !moduleKeys.has(key)));
  const gap = compareGoPackages(expected, claim);
  return gap && forFile(file, gap);
}

function verifyGoMod(
  plan: GoPlan,
  file: string,
  claims: ReadonlyMap<string, GoSourceClaim>,
): ScannerGap | undefined {
  const inventory = plan.moduleInventories.get(file);
  const claim = claims.get(file);
  if (!inventory || !claim || !readOsvProjectLock(plan.mods, file, claim.path))
    return forFile(file, unverifiedFile);
  if ("status" in inventory) return forFile(file, inventory);
  if (inventory.unsupportedResolution)
    return forFile(file, {
      status: "unsupported",
      reason: "OSV cannot verify Go replacement or exclusion scope",
    });
  const gap = compareGoPackages(inventory.keys, claim, inventory.stdlibVersion);
  if (gap) return forFile(file, gap);
  if (inventory.includeGoSum) return verifyGoSum(plan, file, inventory.keys, claims);
  return undefined;
}

export function readOsvProjectGoCoverage(
  plan: GoPlan | undefined,
  report: OsvReport,
): ScannerGap | undefined {
  if (!plan || report.gap || report.unidentifiedSource) return undefined;
  if (
    !sameOsvProjectRoot(plan.mods) ||
    !sameOsvProjectRoot(plan.sidecars) ||
    (plan.sidecars.files.size > 0 && plan.mods.physicalRoot !== plan.sidecars.physicalRoot)
  )
    return { status: "partial", reason: "The Go source directory changed during the scan" };
  const claims = goClaims(plan, report);
  if ("status" in claims) return claims;
  const workspaceGap = readWorkspaceGap(plan);
  if (workspaceGap) return workspaceGap;
  for (const file of plan.mods.files.keys()) {
    const gap = verifyGoMod(plan, file, claims);
    if (gap) return gap;
  }
  return undefined;
}
