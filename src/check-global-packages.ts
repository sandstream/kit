/**
 * Z3, global packages. `kit check` scanned the lockfiles of the project and never looked at what is
 * installed globally: `npm`, `corepack` and every `npm i -g` package sit in each Node install's
 * `lib/node_modules`, run with the user's rights, and no lockfile names them.
 *
 * This reads those folders, so finding the packages executes nothing, builds a synthetic
 * package-lock.json from them in a private temporary folder, and asks osv-scanner about it: the same
 * scanner and the same severity rules as the dependency row. The row says where each vulnerable
 * package lives and prints the global update as text. It never runs it.
 *
 * A package linked from elsewhere (`npm link`) is a symbolic link and is skipped: its version is
 * whatever the linked folder holds. Volta keeps global packages in its own layout and is not read.
 * Also reads the supported installed npm scanner that the project declares for mise. Scope is
 * top-level npm packages. This check does not read Windows installations.
 */
import { lstatSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, normalize, resolve } from "node:path";

import type { SecurityCheckResult } from "./check-security.js";
import { inventoryNodeInstalls } from "./check-installs.js";
import type { InstallEntry, InstallRoots } from "./check-installs.js";
import type { ToolConfig } from "./config.js";
import {
  inventoryMiseNpmScanners,
  MISE_KIT_NPM_SCANNER,
  MISE_KIT_SCANNER_ORIGIN,
} from "./check-mise-npm-inventory.js";
import { npmGlobalPrefixes } from "./npm-global-prefix.js";
import { osvFinding } from "./osv-summary.js";
import { OSV_EXITS, readOsvReport, type OsvReport } from "./osv-report.js";
import { runOsvSourceScan } from "./osv-source-check.js";
import { scannerEvidence, scannerGap, type ScannerGap } from "./check-scanner-evidence.js";
import { airGapView } from "./triage-cooling.js";
import type { AirGapView } from "./triage-cooling.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";
import { resolveToolBin } from "./utils/resolveTool.js";
import { detectRuntimes } from "./upstream-runtimes.js";
import { readRegularFileIfPresent } from "./upstream-safe-read.js";

export interface GlobalPackage {
  name: string;
  version: string;
  /** Where it lives, for the report: `mise node 22.23.4`, `npm prefix`. */
  where: string[];
}

const NAME = "global npm packages";
const LOCKFILE = "package-lock.json";
const NPM_NAME = /^(@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/;
const VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
const MAX_PER_FOLDER = 500;
const MAX_UPDATE_NAMES = 5;
const base = { category: "supply-chain", name: NAME } as const;

const INVENTORY_LIMIT: ScannerGap = {
  status: "partial",
  reason: "the global npm package inventory reached a folder limit",
};

const INVENTORY_UNREADABLE: ScannerGap = {
  status: "partial",
  reason: "a global npm package folder or manifest could not be read",
};
const PREFIX_UNREADABLE: ScannerGap = {
  status: "partial",
  reason: "npm prefix configuration could not be read or resolved",
};
type NoteInventoryGap = (gap: ScannerGap) => void;

/** Printable ASCII on one line: a folder name must not forge a line of the report. */
function plain(value: unknown, max = 80): string {
  return String(value)
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, max);
}

function realFolders(dir: string, noteGap?: NoteInventoryGap): string[] {
  try {
    return readdirSync(dir).filter((name) => {
      if (name.startsWith(".")) return false;
      try {
        const info = lstatSync(join(dir, name));
        return info.isDirectory() && !info.isSymbolicLink();
      } catch {
        noteGap?.(INVENTORY_UNREADABLE);
        return false;
      }
    });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") noteGap?.(INVENTORY_UNREADABLE);
    return [];
  }
}

function readPackage(
  dir: string,
  expected: string,
  noteGap?: NoteInventoryGap,
): { name: string; version: string } | null {
  try {
    const text = readRegularFileIfPresent(join(dir, "package.json"));
    if (text === null) return null;
    const manifest = JSON.parse(text) as { name?: unknown; version?: unknown };
    const name = manifest.name;
    const version = manifest.version;
    const ok =
      typeof name === "string" &&
      name === expected &&
      typeof version === "string" &&
      VERSION.test(version);
    if (!ok) noteGap?.(INVENTORY_UNREADABLE);
    return ok ? { name, version } : null;
  } catch {
    noteGap?.(INVENTORY_UNREADABLE);
    return null;
  }
}

/** The packages directly under one `node_modules`, scoped ones included. */
function packagesIn(
  modules: string,
  noteGap?: NoteInventoryGap,
): { name: string; version: string }[] {
  const out: { name: string; version: string }[] = [];
  const entries = realFolders(modules, noteGap);
  if (entries.length > MAX_PER_FOLDER) noteGap?.(INVENTORY_LIMIT);
  for (const entry of entries.slice(0, MAX_PER_FOLDER)) {
    const candidates = entry.startsWith("@")
      ? realFolders(join(modules, entry), noteGap).map((sub) => `${entry}/${sub}`)
      : [entry];
    for (const name of candidates) {
      if (!NPM_NAME.test(name)) continue;
      const found = readPackage(join(modules, name), name, noteGap);
      if (found) out.push(found);
    }
  }
  return out;
}

interface ModuleDir {
  dir: string;
  where: string;
}

/** The `node_modules` folders that hold global packages, by manager layout. Volta is not read. */
function moduleDirs(
  roots: InstallRoots,
  installs: InstallEntry[],
  noteGap?: NoteInventoryGap,
): ModuleDir[] {
  const out: ModuleDir[] = [];
  for (const e of installs) {
    const label = `${e.manager} node ${plain(e.version, 20)}`;
    if (e.manager === "mise" || e.manager === "nvm" || e.manager === "system") {
      out.push({ dir: join(e.dir, "lib", "node_modules"), where: label });
    } else if (e.manager === "fnm") {
      out.push({ dir: join(e.dir, "installation", "lib", "node_modules"), where: label });
    } else if (e.manager === "homebrew") {
      out.push({
        dir: join(dirname(dirname(dirname(e.dir))), "lib", "node_modules"),
        where: label,
      });
    }
  }
  const defaults = [roots.systemPrefix, ...out.map(({ dir }) => dirname(dirname(dir)))];
  const prefixes = npmGlobalPrefixes(roots.home, roots.env, defaults, () => {
    noteGap?.(PREFIX_UNREADABLE);
  });
  for (const prefix of prefixes) {
    out.push({ dir: join(prefix, "lib", "node_modules"), where: "npm prefix" });
  }
  return out;
}

/** Every global package, once, with every place it lives. Reads folders only. */
export function inventoryGlobalPackages(
  roots: InstallRoots,
  installs: InstallEntry[],
  noteGap?: NoteInventoryGap,
): GlobalPackage[] {
  const byKey = new Map<string, GlobalPackage>();
  const seen = new Set<string>();
  for (const { dir, where } of moduleDirs(roots, installs, noteGap)) {
    for (const p of packagesIn(dir, noteGap)) {
      const key = `${p.name}@${p.version}`;
      const known = byKey.get(key);
      const stamp = `${dir}\u0000${key}`;
      if (seen.has(stamp)) continue;
      seen.add(stamp);
      if (known) known.where.push(where);
      else byKey.set(key, { name: p.name, version: p.version, where: [where] });
    }
  }
  return [...byKey.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** A package-lock.json (v3) for osv-scanner. A second version of one name is nested so the keys differ. */
export function syntheticLockfile(pkgs: GlobalPackage[]): string {
  const packages: Record<string, unknown> = { "": { name: "kit-global-packages" } };
  const used = new Set<string>();
  pkgs.forEach((p, i) => {
    if (!NPM_NAME.test(p.name) || !VERSION.test(p.version)) return;
    const flat = `node_modules/${p.name}`;
    const key = used.has(p.name) ? `node_modules/__kit_global_${i}/${flat}` : flat;
    used.add(p.name);
    packages[key] = { version: p.version };
  });
  return `${JSON.stringify({ name: "kit-global-packages", lockfileVersion: 3, requires: true, packages }, null, 2)}\n`;
}

function unverified(
  why: string,
  suggestion?: string,
  scannerScope?: { inventoryGap?: ScannerGap },
): SecurityCheckResult {
  const row: SecurityCheckResult = {
    ...base,
    status: "warn",
    severity: "medium",
    detail: `unverified: ${plain(why, 200)}`,
    ...(suggestion ? { suggestion } : {}),
  };
  if (!scannerScope) return row;
  const { inventoryGap } = scannerScope;
  return scannerEvidence(row, 0, {
    status: "unavailable",
    reason: inventoryGap ? `${why}. ${inventoryGap.reason}` : why,
    didNotStart: true,
  });
}

function whereText(pkgs: GlobalPackage[], affected: { name: string; version: string }[]): string {
  return affected
    .slice(0, 6)
    .map((a) => {
      const hit = pkgs.find((p) => p.name === a.name && p.version === a.version);
      const places = hit
        ? hit.where
            .slice(0, 3)
            .map((w) => plain(w, 40))
            .join(", ")
        : "?";
      return `${plain(a.name, 60)} ${plain(a.version, 20)} in ${places}`;
    })
    .join("; ");
}

function globalUpdateSuggestion(
  pkgs: GlobalPackage[],
  affected: { name: string; version: string }[],
): string | undefined {
  const globalPackages = pkgs.filter((pkg) =>
    pkg.where.some((origin) => origin !== MISE_KIT_SCANNER_ORIGIN),
  );
  const names = affected
    .filter((item) =>
      globalPackages.some((pkg) => pkg.name === item.name && pkg.version === item.version),
    )
    .map(({ name }) => name)
    .filter((name) => NPM_NAME.test(name));
  return (
    [...new Set(names)]
      .slice(0, MAX_UPDATE_NAMES)
      .map((name) => `npm install -g ${name}@latest`)
      .join("; ") || undefined
  );
}

function packageScope(pkgs: GlobalPackage[]): string {
  return pkgs.some((pkg) => pkg.where.includes(MISE_KIT_SCANNER_ORIGIN))
    ? "installed npm packages, including configured mise Kit scanners"
    : "global npm packages";
}

function globalInventoryGap(
  pkgs: GlobalPackage[],
  report: OsvReport,
  lockfile?: string,
): ScannerGap | undefined {
  if (!report.sources.length && !report.unidentifiedSource)
    return { status: "missing", reason: "OSV did not report the global npm lockfile" };
  const sourceMatches = ({ path, type }: OsvReport["sources"][number]) =>
    type === "lockfile" &&
    (lockfile ? resolve(dirname(lockfile), path) === lockfile : normalize(path) === LOCKFILE);
  if (report.unidentifiedSource || !report.sources.every(sourceMatches))
    return {
      status: "partial",
      reason: "OSV reported a source other than the global npm lockfile",
    };
  const expected = new Set(pkgs.map(({ name, version }) => JSON.stringify([name, version])));
  const observed = new Set(
    report.inventory.map(({ ecosystem, name, version }) =>
      ecosystem === "npm" && version ? JSON.stringify([name, version]) : "",
    ),
  );
  if (observed.size !== expected.size || [...observed].some((key) => !expected.has(key)))
    return {
      status: "partial",
      reason: "OSV did not report the exact global npm package versions",
    };
  return undefined;
}

/** The verdict for the packages and the scanner output. Pure. */
export function judgeGlobalPackages(
  pkgs: GlobalPackage[],
  run: GlobalOsvRun | null,
  inventoryGap?: ScannerGap,
): SecurityCheckResult {
  if (pkgs.length === 0) {
    if (inventoryGap)
      return scannerEvidence({ ...base, status: "warn", detail: "" }, 0, inventoryGap);
    return {
      ...base,
      status: "skip",
      detail: "no global npm packages found in the Node installs or the npm prefix",
    };
  }
  if (run === null)
    return scannerEvidence({ ...base, status: "warn", detail: "" }, 0, {
      status: "unavailable",
      reason: `osv-scanner gave no result for ${pkgs.length} global npm packages`,
    });
  const report = readOsvReport(run.stdout);
  const { count } = report;
  const gap =
    scannerGap(report, { ...run, ok: run.code === 0, exitCode: run.code }, OSV_EXITS) ??
    inventoryGap ??
    globalInventoryGap(pkgs, report, run.lockfile);
  if (count === 0) {
    const row: SecurityCheckResult = {
      ...base,
      status: "pass",
      detail: `${pkgs.length} ${packageScope(pkgs)}, none with a known vulnerability`,
    };
    return scannerEvidence(row, count, gap);
  }
  const finding = osvFinding(NAME, report);
  const affected = finding.affected ?? [];
  const detail = finding.detail.replace(/\s*-run: osv-scanner -r \.$/, "");
  return scannerEvidence(
    {
      ...finding,
      detail: `${detail}. Where: ${whereText(pkgs, affected)}`,
      suggestion: globalUpdateSuggestion(pkgs, affected),
    },
    count,
    gap,
  );
}

type GlobalOsvRun = { code: number; lockfile?: string } & Pick<
  ExecResult,
  "stdout" | "truncated" | "timedOut" | "noNumericExitStatus" | "didNotStart"
>;

export interface GlobalDeps {
  platform: string;
  roots: InstallRoots;
  installs: (roots: InstallRoots) => InstallEntry[];
  packages: (
    roots: InstallRoots,
    installs: InstallEntry[],
    noteGap?: NoteInventoryGap,
  ) => GlobalPackage[];
  detectNode: (root: string) => { declared: string | null } | null;
  osvBin: () => Promise<string | null>;
  runOsv: (bin: string, dir: string) => Promise<GlobalOsvRun>;
  airGap: (cwd: string) => Promise<AirGapView>;
}

function defaultDeps(): GlobalDeps {
  const env = process.env;
  const prefixes = [
    "/opt/homebrew",
    "/usr/local",
    ...(env.HOMEBREW_PREFIX ? [env.HOMEBREW_PREFIX] : []),
  ];
  return {
    platform: process.platform,
    roots: { home: env.HOME || homedir(), env, brewPrefixes: prefixes, systemPrefix: "/usr/local" },
    installs: inventoryNodeInstalls,
    packages: inventoryGlobalPackages,
    detectNode: (root) => detectRuntimes(root).find((r) => r.id === "node") ?? null,
    osvBin: () => resolveToolBin("osv-scanner"),
    runOsv: async (bin, dir) => {
      const r = await runOsvSourceScan(["--format", "json", "--lockfile", LOCKFILE], (args) =>
        execFileNoThrow(bin, args, { timeout: 120_000, cwd: dir }),
      );
      return { ...r, code: r.exitCode };
    },
    airGap: airGapView,
  };
}

async function scan(
  bin: string,
  pkgs: GlobalPackage[],
  d: GlobalDeps,
): Promise<GlobalOsvRun | null> {
  const dir = mkdtempSync(join(tmpdir(), "kit-global-packages-"));
  try {
    const root = realpathSync(dir);
    const lockfile = join(root, LOCKFILE);
    writeFileSync(lockfile, syntheticLockfile(pkgs), { mode: 0o600 });
    return { ...(await d.runOsv(bin, root)), lockfile };
  } catch {
    return null;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function collectPackages(d: GlobalDeps, nodeProject: boolean, tools: ToolConfig | undefined) {
  const gaps: { globals?: ScannerGap; mise?: ScannerGap } = {};
  const globals = nodeProject
    ? d.packages(d.roots, d.installs(d.roots), (gap) => {
        gaps.globals ??= gap;
      })
    : [];
  const scannerPackages = inventoryMiseNpmScanners(tools, d.roots, (gap) => {
    gaps.mise = gap;
  });
  const key = (pkg: GlobalPackage) => `${pkg.name}@${pkg.version}`;
  const combined = new Map(globals.map((pkg) => [key(pkg), pkg]));
  for (const pkg of scannerPackages) {
    const other = combined.get(key(pkg));
    combined.set(key(pkg), { ...pkg, where: [...pkg.where, ...(other?.where ?? [])] });
  }
  const pkgs = [...combined.values()];
  const inventoryGap: ScannerGap | undefined = gaps.mise
    ? {
        status: gaps.globals || pkgs.length > 0 ? "partial" : gaps.mise.status,
        reason: gaps.globals ? `${gaps.mise.reason}. ${gaps.globals.reason}` : gaps.mise.reason,
        ...(pkgs.length ? {} : { didNotStart: true }),
      }
    : gaps.globals;
  return { pkgs, inventoryGap };
}

/** Check global Node packages and the configured, supported mise npm scanner inventory. */
export async function checkGlobalPackages(
  root: string,
  deps?: Partial<GlobalDeps>,
  tools?: ToolConfig,
  inheritedAirGap = false,
): Promise<SecurityCheckResult[]> {
  const d: GlobalDeps = { ...defaultDeps(), ...deps };
  const nodeProject = d.detectNode(root) !== null;
  const scannerConfigured = !!tools && Object.hasOwn(tools, MISE_KIT_NPM_SCANNER);
  if (!nodeProject && !scannerConfigured) return [];
  if (d.platform === "win32") {
    if (scannerConfigured)
      return [
        judgeGlobalPackages([], null, {
          status: "unsupported",
          reason: "the configured mise Kit scanner inventory is not supported on Windows",
          didNotStart: true,
        }),
      ];
    return [{ ...base, status: "skip", detail: "global packages are not read on Windows yet" }];
  }
  const { pkgs, inventoryGap } = collectPackages(d, nodeProject, tools);
  if (pkgs.length === 0) return [judgeGlobalPackages(pkgs, null, inventoryGap)];
  const scope = packageScope(pkgs);
  const scannerScope = scannerConfigured ? { inventoryGap } : undefined;
  if (inheritedAirGap || (await d.airGap(root)).enabled) {
    return [
      unverified(
        `air-gap is on, so the advisories of ${pkgs.length} ${scope} are not queried`,
        undefined,
        scannerScope,
      ),
    ];
  }
  const bin = await d.osvBin();
  if (!bin) {
    const why = `osv-scanner is not installed, so ${pkgs.length} ${scope} are not scanned`;
    return [
      unverified(
        why,
        "Install osv-scanner (mise use aqua:google/osv-scanner) and run kit check again",
        scannerScope,
      ),
    ];
  }
  return [judgeGlobalPackages(pkgs, await scan(bin, pkgs, d), inventoryGap)];
}
