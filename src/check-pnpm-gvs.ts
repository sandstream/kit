/**
 * Static check for pnpm v12 global-virtual-store path traversal (`GHSA-jg5c-8mvg-5wph`).
 *
 * `GHSA-jg5c-8mvg-5wph` affects Rust pnpm v12 (`>= 12.0.0 < 12.10.0`, patched in `12.10.0`):
 * when `enable-global-virtual-store=true` (or `enableGlobalVirtualStore: true`) is set,
 * fresh/resolving installs copy raw dependency `version` strings into virtual-store slot paths
 * without normalizing `..`, enabling arbitrary file writes outside the store.
 *
 * Flags:
 *  1. `enable-global-virtual-store=true` in `.npmrc` or `enableGlobalVirtualStore: true` in
 *     `pnpm-workspace.yaml` paired with `packageManager: "pnpm@12.<10"` in `package.json`.
 *  2. Path-traversal package keys (`..` segments, e.g. `evil@../../tmp/x`) in `pnpm-lock.yaml`.
 *
 * Returns `[]` on repos without pnpm GVS or lockfile traversal issues. Read-only, deterministic.
 */
import { resolve } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const MAX_BYTES = 4 * 1024 * 1024;

const GVS_RULE = {
  id: "GHSA-jg5c-8mvg-5wph",
  source: "cwe" as const,
  ref: "https://github.com/pnpm/pnpm/security/advisories/GHSA-jg5c-8mvg-5wph",
  title: "pnpm v12 Global Virtual Store Path Traversal",
};

/** True when `.npmrc` enables `enable-global-virtual-store=true`. Pure. */
export function hasNpmrcGlobalVirtualStore(npmrc: string): boolean {
  for (const raw of npmrc.split(/\r?\n/)) {
    const line = raw.replace(/[;#].*$/, "").trim();
    if (/^enable-global-virtual-store\s*=\s*true$/i.test(line)) return true;
  }
  return false;
}

/** True when `pnpm-workspace.yaml` enables `enableGlobalVirtualStore: true`. Pure. */
export function hasWorkspaceGlobalVirtualStore(yaml: string): boolean {
  for (const raw of yaml.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    if (/^enable(?:GlobalVirtualStore|-global-virtual-store)\s*:\s*['"]?true['"]?$/i.test(line)) {
      return true;
    }
  }
  return false;
}

/**
 * Parse `packageManager: "pnpm@<ver>"` and return the vulnerable version string when it falls in
 * `>= 12.0.0 < 12.10.0` (GHSA-jg5c-8mvg-5wph), or null otherwise. Pure.
 */
export function vulnerablePnpmPackageManager(packageJsonText: string): string | null {
  let parsed: { packageManager?: unknown };
  try {
    parsed = JSON.parse(packageJsonText) as { packageManager?: unknown };
  } catch {
    return null;
  }
  if (typeof parsed.packageManager !== "string") return null;
  const m = /^pnpm@(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    parsed.packageManager.trim(),
  );
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  if (major === 12 && minor < 10) return parsed.packageManager.trim();
  return null;
}

/**
 * Find package keys in `pnpm-lock.yaml` whose version part contains a `..` traversal segment
 * (e.g. `evil@../../../../tmp/pwn:` or `'@scope/pkg@../pwn':`). Pure.
 */
export function findPnpmLockTraversalKeys(lockYaml: string): { key: string; line: number }[] {
  const hits: { key: string; line: number }[] = [];
  const lines = lockYaml.split(/\r?\n/);
  let inPackages = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^(?:packages|snapshots)\s*:\s*(#.*)?$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (/^[A-Za-z0-9_-]+\s*:/.test(line)) {
      inPackages = false;
      continue;
    }
    if (!inPackages) continue;
    const m = /^ {2}['"]?([^'":\r\n]+@[^'":\r\n]+)['"]?\s*:/.exec(line);
    if (!m) continue;
    const key = m[1]!;
    const atIdx = key.lastIndexOf("@");
    const ver = atIdx > 0 ? key.slice(atIdx + 1) : "";
    // Reject `..` segments in version part (skip benign `file:../local` workspace refs).
    if (ver && !ver.startsWith("file:") && /(?:^|[\\/])\.\.(?:$|[\\/])/.test(ver)) {
      hits.push({ key, line: i + 1 });
    }
  }
  return hits;
}

export interface PnpmGvsInputs {
  npmrc?: string;
  pnpmWorkspace?: string;
  packageJson?: string;
  pnpmLock?: string;
}

/** Pure analyzer for pnpm GVS vulnerability config + lockfile traversal keys. */
export function auditPnpmGvs(inputs: PnpmGvsInputs): SecurityCheckResult[] {
  const out: SecurityCheckResult[] = [];
  const gvsSource =
    inputs.npmrc && hasNpmrcGlobalVirtualStore(inputs.npmrc)
      ? ".npmrc"
      : inputs.pnpmWorkspace && hasWorkspaceGlobalVirtualStore(inputs.pnpmWorkspace)
        ? "pnpm-workspace.yaml"
        : null;

  if (gvsSource && inputs.packageJson) {
    const vulnPm = vulnerablePnpmPackageManager(inputs.packageJson);
    if (vulnPm) {
      out.push({
        category: "supply-chain",
        name: "pnpm global-virtual-store escape (GHSA-jg5c-8mvg-5wph)",
        status: "fail",
        severity: "critical",
        detail: `${gvsSource} enables global-virtual-store with packageManager "${vulnPm}" (< pnpm@12.10.0) — vulnerable to arbitrary file write via dependency version traversal (GHSA-jg5c-8mvg-5wph)`,
        suggestion:
          "upgrade packageManager to pnpm@12.10.0 or later, disable enable-global-virtual-store, and use --frozen-lockfile in CI",
        rule: GVS_RULE,
      });
    }
  }

  if (inputs.pnpmLock) {
    const hits = findPnpmLockTraversalKeys(inputs.pnpmLock);
    if (hits.length > 0) {
      const sample = hits
        .slice(0, 3)
        .map((h) => `${h.key} (line ${h.line})`)
        .join(", ");
      out.push({
        category: "supply-chain",
        name: "pnpm-lock.yaml traversal package key (GHSA-jg5c-8mvg-5wph)",
        status: "fail",
        severity: "critical",
        detail: `pnpm-lock.yaml contains ${hits.length} package key(s) with path-traversal segments: ${sample}`,
        suggestion:
          "inspect and reject the lockfile change immediately; regenerate pnpm-lock.yaml with pnpm >= 12.10.0",
        rule: GVS_RULE,
      });
    }
  }

  return out;
}

function readOptionalUtf8(path: string): string | undefined {
  try {
    const bytes = readRegularFileBytesIfPresent(path, MAX_BYTES);
    return bytes ? bytes.toString("utf8") : undefined;
  } catch {
    return undefined;
  }
}

/** Check a repository on disk for pnpm GVS escape configuration or traversal lockfile keys. */
export function checkPnpmGvs(root: string): SecurityCheckResult[] {
  return auditPnpmGvs({
    npmrc: readOptionalUtf8(resolve(root, ".npmrc")),
    pnpmWorkspace: readOptionalUtf8(resolve(root, "pnpm-workspace.yaml")),
    packageJson: readOptionalUtf8(resolve(root, "package.json")),
    pnpmLock: readOptionalUtf8(resolve(root, "pnpm-lock.yaml")),
  });
}
