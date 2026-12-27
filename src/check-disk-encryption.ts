/**
 * Disk-encryption check — verify the host's full-disk encryption is enabled.
 *
 * Why: kit's secret-dense local state (`~/.kit/memory.db`, materialized
 * `.env.local`) is plaintext at rest, protected only by 0600 perms. The correct
 * at-rest control for a whole secret-dense store is OS full-disk encryption
 * (FileVault / LUKS / BitLocker). This verifies it is ON and warns loudly if not —
 * a stolen laptop with FDE off exposes every cached secret.
 *
 * Also flags the `KIT_MEMORY_DIR` foot-gun: if the memory store is redirected
 * INTO a git working tree, the secret-dense DB could be committed and pushed.
 *
 * Deterministic, zero-LLM, FAIL-OPEN: when we cannot determine the status
 * (unknown OS, command missing, CI/container), we SKIP rather than cry wolf.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { resolve, relative, isAbsolute, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { readGovernedWorktreeRoot } from "./git-config-source.js";
import { getMemoryDir } from "./memory/module.js";

const exec = promisify(execFile);

// ─── Pure interpreters (unit-tested) ────────────────────────────────────────

/** macOS `fdesetup status`: true = on, false = off, null = indeterminate. */
export function interpretFileVault(out: string): boolean | null {
  const states = statusLines(out, /^FileVault is (On|Off)\.?$/i);
  return states.size === 1 ? states.has("on") : null;
}

/** Windows `manage-bde -status`: true = protected, false = off, null = unknown. */
export function interpretBitLocker(out: string): boolean | null {
  const status = bitLockerObservation(out);
  return status === null ? null : status === "on";
}

function statusLines(out: string, pattern: RegExp): Set<string> {
  return new Set(
    out.split(/\r\n?|\n/).flatMap((line) => {
      const match = pattern.exec(line.trim());
      return match?.[1] ? [match[1].toLowerCase()] : [];
    }),
  );
}

function bitLockerObservation(out: string): "on" | "off" | "decrypted" | null {
  const protection = statusLines(out, /^Protection Status:\s*(\S.*)$/i);
  const conversion = statusLines(out, /^Conversion Status:\s*(\S.*)$/i);
  if (protection.size > 1 || conversion.size > 1) return null;
  const decrypted = conversion.has("fully decrypted");
  if (protection.has("protection on")) return decrypted ? null : "on";
  if (decrypted) return "decrypted";
  return protection.has("protection off") ? "off" : null;
}

function systemVolumeStatus(stdout: string): string | null {
  const lines = stdout.split(/\r\n?|\n/);
  let header: number | undefined;
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    if (!/^Volume\b/i.test(line)) continue;
    if (header !== undefined || !/^Volume\s+C:(?:\s+\[.*\])?$/i.test(line)) return null;
    header = index;
  }
  return header === undefined ? null : lines.slice(header + 1).join("\n");
}

/** Linux `lsblk -o TYPE`: a `crypt` device ⇒ encrypted volume present (true),
 *  otherwise indeterminate (null) — absence is NOT proof of "off". */
export function interpretLsblk(out: string): boolean | null {
  return /(^|\s)crypt(\s|$)/m.test(out) ? true : null;
}

/** Is the memory dir inside the repo working tree (committable foot-gun)? */
export function memoryDirInsideRepo(memDir: string, repoRoot: string): boolean {
  // Containment via path.relative (mirrors plugin-loader): if memDir is the repo
  // root or below it, the relative path is "" or doesn't escape with "..". This is
  // cross-platform — `r + "/"` would miss Windows "\\" separators (#43).
  const rel = relative(resolve(repoRoot), resolve(memDir));
  return rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
}

// ─── Checks ─────────────────────────────────────────────────────────────────

const SKIP: Omit<SecurityCheckResult, "detail"> & { detail: string } = {
  category: "exposure",
  name: "disk encryption",
  status: "skip",
  detail: "could not determine full-disk-encryption status",
};

type ReadStatus = (file: string, args: string[], timeout: number) => Promise<string>;

const readDiskStatus: ReadStatus = async (file, args, timeout) =>
  (await exec(file, args, { timeout, encoding: "utf8" })).stdout;

function observedFinding(
  pattern: string,
  witness: string,
): Pick<
  SecurityCheckResult,
  "severity" | "hasFindings" | "expectedReportedFindingCount" | "findingSources"
> {
  const severity = "high";
  return {
    severity,
    hasFindings: true,
    expectedReportedFindingCount: 1,
    findingSources: [
      { severity, evidence: { status: "missing", reported: [{ pattern }, { pattern: witness }] } },
    ],
  };
}

function fileVaultRow(stdout: string): SecurityCheckResult {
  const on = interpretFileVault(stdout);
  if (on === true) return { ...SKIP, status: "pass", detail: "FileVault is enabled" };
  if (on === null) return SKIP;
  return {
    ...SKIP,
    status: "warn",
    detail: "FileVault is off. The local Kit store may be unencrypted at rest.",
    suggestion: "Enable FileVault from Privacy & Security in System Settings.",
    ...observedFinding("disk-encryption-filevault-off", "fdesetup status: FileVault is Off."),
  };
}

function bitLockerRow(stdout: string): SecurityCheckResult {
  const volume = systemVolumeStatus(stdout);
  if (volume === null) return SKIP;
  const observed = bitLockerObservation(volume);
  if (observed === "on") return { ...SKIP, status: "pass", detail: "BitLocker protection is on" };
  if (observed === null) return SKIP;
  const decrypted = observed === "decrypted";
  const pattern = decrypted ? "fully-decrypted" : "protection-off";
  const witness = decrypted
    ? "Conversion Status: Fully Decrypted"
    : "Protection Status: Protection Off";
  return {
    ...SKIP,
    status: "warn",
    detail: decrypted
      ? "BitLocker reports that volume C: is fully decrypted."
      : "BitLocker protection is off for volume C:.",
    suggestion: "Enable BitLocker from Device encryption in Privacy & security.",
    ...observedFinding(`disk-encryption-bitlocker-${pattern}`, `manage-bde -status C: ${witness}`),
  };
}

/**
 * Verify full-disk encryption. Fail-open: any uncertainty → skip.
 */
export async function checkDiskEncryption({
  platform = process.platform,
  ci = Boolean(process.env.CI),
  readStatus = readDiskStatus,
}: {
  platform?: NodeJS.Platform;
  ci?: boolean;
  readStatus?: ReadStatus;
} = {}): Promise<SecurityCheckResult> {
  // Don't cry wolf in CI / containers — those aren't the at-rest threat model.
  if (ci) {
    return { ...SKIP, detail: "skipped in CI (not the at-rest threat model)" };
  }

  try {
    if (platform === "darwin") {
      return fileVaultRow(await readStatus("fdesetup", ["status"], 5_000));
    }

    if (platform === "win32") {
      return bitLockerRow(await readStatus("manage-bde", ["-status", "C:"], 8_000));
    }

    if (platform === "linux") {
      const stdout = await readStatus("lsblk", ["-o", "TYPE"], 5_000);
      if (interpretLsblk(stdout) === true) {
        return {
          category: "exposure",
          name: "disk encryption",
          status: "pass",
          detail: "Linux reports a crypt block device. The memory store volume remains unverified.",
        };
      }
      // No crypt device found. Per this module's fail-open contract, absence is
      // NOT proof FDE is off (encrypted host VM, LVM-on-LUKS not surfaced, etc.),
      // and unlike macOS/Windows, Linux has no authoritative "off" signal. Skip
      // rather than cry wolf with a warn that would flip kit check's exit code.
      return {
        ...SKIP,
        detail:
          "could not confirm full-disk encryption on Linux (no LUKS device found) — verify your disk is encrypted",
        suggestion:
          "Confirm with: lsblk (look for type 'crypt'), or your distro's disk-encryption settings",
      };
    }

    return SKIP;
  } catch {
    return SKIP; // command missing / not permitted → fail-open
  }
}

interface MemoryStoreSelection {
  directory: string;
  directoryConfigured: boolean;
  storageCwd: string;
  database?: string;
}

function currentMemorySelection(): MemoryStoreSelection {
  return {
    directory: getMemoryDir(),
    directoryConfigured: process.env.KIT_MEMORY_DIR !== undefined,
    storageCwd: process.cwd(),
    database: process.env.KIT_MEMORY_DB,
  };
}

const MEMORY_LOCATION = { category: "exposure", name: "memory store location" } as const;

/** Drive-relative Windows paths depend on the native working directory of that drive. */
function isDriveRelative(path: string): boolean {
  return process.platform === "win32" && /^[a-z]:(?![\\/])/i.test(path);
}

function compareMemoryLocations(root: string, selection: MemoryStoreSelection) {
  const { directory, directoryConfigured, storageCwd, database } = selection;
  const directoryLabel = directoryConfigured ? "KIT_MEMORY_DIR" : "default memory directory";
  const selectedPaths = [
    { path: directory, label: directoryLabel, rule: "memory-store-inside-repository" },
  ];
  // The implicit database is covered by its directory. SQLite reserves the other two values.
  if (database !== undefined && database !== "" && database !== ":memory:") {
    selectedPaths.push({
      path: database,
      label: "KIT_MEMORY_DB",
      rule: "memory-database-inside-repository",
    });
  }

  const findingSources: NonNullable<SecurityCheckResult["findingSources"]> = [];
  let unsupported = false;
  for (const { path, label, rule } of selectedPaths) {
    if (isDriveRelative(path) || (label === "KIT_MEMORY_DB" && path.startsWith("file:"))) {
      unsupported = true;
      continue;
    }
    if (memoryDirInsideRepo(resolve(storageCwd, path), root)) {
      findingSources.push({
        severity: "high",
        evidence: {
          status: "missing",
          reported: [
            { pattern: rule },
            { pattern: label + " resolves inside the checked project tree" },
          ],
        },
      });
    }
  }
  return { findingSources, unsupported };
}

/** Compare configured memory paths without opening the store or resolving symlinks. */
export function checkMemoryDirSafety(
  cwd = process.cwd(),
  selection = currentMemorySelection(),
): SecurityCheckResult {
  const root = readGovernedWorktreeRoot(cwd);
  if (!root) {
    return {
      ...MEMORY_LOCATION,
      status: "skip",
      detail: "Could not identify the Git working tree.",
    };
  }
  const { findingSources, unsupported } = compareMemoryLocations(root, selection);
  const hasFindings = findingSources.length > 0;
  if (!hasFindings && !unsupported) {
    return {
      ...MEMORY_LOCATION,
      status: "pass",
      detail: "The configured memory paths are lexically outside the Git working tree.",
    };
  }
  const detail = hasFindings
    ? "A configured memory path is inside the Git working tree."
    : "A configured memory path uses an unsupported format.";
  return {
    ...MEMORY_LOCATION,
    detail,
    status: "warn",
    severity: "high",
    ...(hasFindings && {
      hasFindings: true,
      expectedReportedFindingCount: findingSources.length,
      findingSources,
      suggestion: "Point the configured memory path outside the working tree.",
    }),
    ...(unsupported && {
      didNotRun: true,
      scanIncomplete: true,
      evidenceStatus: hasFindings ? "partial" : "unsupported",
    }),
  };
}
