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
import { resolve, relative, isAbsolute } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import { getMemoryDir } from "./memory/db.js";
import { getCurrentProjectRoot } from "./memory/project.js";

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
  const protection = statusLines(out, /^Protection Status:\s*Protection (On|Off)$/i);
  const decrypted = statusLines(out, /^Conversion Status:\s*(Fully Decrypted)$/i).size > 0;
  if (protection.has("on")) return protection.has("off") || decrypted ? null : "on";
  if (decrypted) return "decrypted";
  return protection.has("off") ? "off" : null;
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
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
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
    suggestion: "Enable FileVault: System Settings → Privacy & Security → FileVault",
    ...observedFinding("disk-encryption-filevault-off", "fdesetup status: FileVault is Off."),
  };
}

function bitLockerRow(stdout: string): SecurityCheckResult {
  const volumes = statusLines(stdout, /^Volume ([a-z]):(?:\s.*)?$/i);
  if (volumes.size > 0 && (volumes.size !== 1 || !volumes.has("c"))) return SKIP;
  const observed = bitLockerObservation(stdout);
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
    suggestion: "Enable BitLocker: Settings → Privacy & security → Device encryption",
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
          detail: "LUKS-encrypted volume detected",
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

/**
 * Flag the KIT_MEMORY_DIR foot-gun: secret-dense store redirected into a repo.
 * Sync, fail-open.
 */
export function checkMemoryDirSafety(paths?: {
  memoryDir: string;
  repositoryRoot: string;
  configured: boolean;
}): SecurityCheckResult {
  try {
    const configuredDir = paths ? undefined : process.env.KIT_MEMORY_DIR;
    const memDir = paths?.memoryDir ?? configuredDir ?? getMemoryDir();
    const repoRoot = paths?.repositoryRoot ?? getCurrentProjectRoot();
    if (memoryDirInsideRepo(memDir, repoRoot)) {
      const configured = paths?.configured ?? configuredDir !== undefined;
      const setting = configured ? "KIT_MEMORY_DIR" : "default memory directory";
      return {
        category: "exposure",
        name: "memory store location",
        status: "warn",
        detail:
          "The memory directory resolves inside the checked project tree. A database at this path could be committed.",
        suggestion:
          "Unset KIT_MEMORY_DIR (defaults to ~/.kit, outside any repo) or point it outside the working tree",
        ...observedFinding(
          "memory-store-inside-repository",
          `${setting} resolves inside the checked project tree`,
        ),
      };
    }
    return {
      category: "exposure",
      name: "memory store location",
      status: "pass",
      detail: "memory store lives outside the repo working tree",
    };
  } catch {
    return {
      category: "exposure",
      name: "memory store location",
      status: "skip",
      detail: "could not resolve memory store / repo root",
    };
  }
}
