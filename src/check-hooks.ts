import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { existsSync, lstatSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import type { HooksConfig } from "./config.js";
import { missingHookCommands, resolveHooksDir } from "./hooks.js";
import {
  reportedFindingLabels,
  validatedFindingFile,
  type SourceEvidence,
} from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

export interface HookCheckResult {
  hookName: string;
  installed: boolean;
  /**
   * False when the file exists but carries no execute bit. git does not run such a
   * hook and does not say so, which makes it strictly worse than a missing hook: the
   * operator is told the gate is installed while nothing enforces it. Reported as a
   * FAIL (not a warn) on every surface — see the doctor.ts / check-run.ts mappings.
   */
  executable: boolean;
  upToDate: boolean;
  detail: string;
  findingEvidence?: SourceEvidence;
  didNotRun?: true;
}

/**
 * The one status rule for a hook row, shared by `kit check --json` (check-run.ts) and
 * `kit doctor` (doctor.ts) so the two surfaces cannot disagree about what a broken hook
 * is worth. Missing, non-executable, or outdated is a FAIL: at least one declared
 * command does not run. An older hook may still run other commands, but cannot
 * satisfy the current contract.
 */
export function hookCheckStatus(h: HookCheckResult): "pass" | "fail" {
  return h.installed && h.executable && h.upToDate ? "pass" : "fail";
}

/**
 * Whether git would run this file as a hook. On win32 the POSIX mode bits do not
 * describe executability (git-for-windows runs hooks regardless), so the check would
 * be a false failure there and is skipped.
 */
function isExecutable(entry: BigIntStats): boolean {
  return process.platform === "win32" || (entry.mode & 0o111n) !== 0n;
}

function missingHookStatus(path: string): "missing" | "unavailable" {
  try {
    let parent = dirname(path);
    for (;;) {
      if (lstatSync(parent, { throwIfNoEntry: false })) {
        return statSync(parent).isDirectory() ? "missing" : "unavailable";
      }
      const ancestor = dirname(parent);
      if (ancestor === parent) return "unavailable";
      parent = ancestor;
    }
  } catch {
    return "unavailable";
  }
}

function inspectHookEntry(path: string): BigIntStats | "missing" | "unavailable" {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return code === "ENOENT" ? missingHookStatus(path) : "unavailable";
  }
}

/** Name the observed directory entry, even when it is a link. */
function hookSourceFile(cwd: string, path: string): string | undefined {
  try {
    const root = realpathSync.native(cwd);
    const parent = realpathSync.native(dirname(path));
    const rel = relative(root, resolve(parent, basename(path)));
    const segments = rel.split(sep);
    if (isAbsolute(rel) || segments[0] === "..") return undefined;
    return validatedFindingFile(segments.join("/"));
  } catch {
    return undefined;
  }
}

/**
 * Check if git hooks are installed and up-to-date
 */
export async function checkHooks(
  config: HooksConfig,
  gitDir = ".git",
  cwd = process.cwd(),
): Promise<HookCheckResult[]> {
  const results: HookCheckResult[] = [];
  // The SAME resolver the writer uses. Hardcoding `<gitDir>/hooks` here meant that with an
  // external `core.hooksPath`, kit installed to one directory and reported on another: the
  // declared hooks read as "not installed" while they were installed and firing (#496).
  const hooksDir = resolveHooksDir(gitDir, cwd);

  for (const [hookName, commands] of Object.entries(config)) {
    if (!commands || commands.length === 0) {
      continue;
    }

    const result = checkHook(cwd, hooksDir, hookName, commands);
    results.push(result);
  }

  return results;
}

/**
 * Check a single git hook
 */
function checkHook(
  cwd: string,
  hooksDir: string,
  hookName: string,
  commands: string[],
): HookCheckResult {
  const hookPath = resolve(hooksDir, hookName);
  const base = { hookName, installed: false, executable: false, upToDate: false };
  const entry = inspectHookEntry(hookPath);
  if (entry === "unavailable") {
    return { ...base, detail: "could not verify the hook file", didNotRun: true };
  }
  if (entry === "missing") {
    return {
      ...base,
      detail: "not installed",
      findingEvidence: reportedFindingLabels(undefined, "git-hook-missing"),
    };
  }
  const file = hookSourceFile(cwd, hookPath);
  if (entry.isSymbolicLink()) {
    return {
      ...base,
      detail: "symbolic link hook refused; use a regular executable hook file",
      findingEvidence: reportedFindingLabels(file, "git-hook-symbolic-link"),
    };
  }
  if (!entry.isFile()) {
    return {
      ...base,
      detail: "the hook path must be a regular file",
      findingEvidence: reportedFindingLabels(file, "git-hook-not-regular-file"),
    };
  }
  if (!isExecutable(entry)) {
    return {
      ...base,
      installed: true,
      detail: "not executable; git will not run it (run kit hooks install)",
      findingEvidence: reportedFindingLabels(file, "git-hook-not-executable"),
    };
  }
  return checkHookContent(hookPath, hookName, commands, file, entry);
}

function checkHookContent(
  hookPath: string,
  hookName: string,
  commands: string[],
  file: string | undefined,
  entry: BigIntStats,
): HookCheckResult {
  try {
    const bytes = readRegularFileBytesIfPresent(hookPath, undefined, entry);
    if (bytes === null) return unverifiedHookContent(hookName);
    const content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const missing = missingHookCommands(content, commands);
    const upToDate = missing.length === 0;
    const external = !content.includes("# Generated by kit");
    return {
      hookName,
      installed: true,
      executable: true,
      upToDate,
      ...(!upToDate && {
        findingEvidence: reportedFindingLabels(file, "git-hook-command-missing"),
      }),
      detail: external
        ? upToDate
          ? `externally managed; ${commands.length} configured command(s) present`
          : `not managed by kit; missing ${missing.length} configured command(s)`
        : upToDate
          ? `${commands.length} command(s)`
          : "outdated (run kit hooks install)",
    };
  } catch {
    return unverifiedHookContent(hookName);
  }
}

function unverifiedHookContent(hookName: string): HookCheckResult {
  return {
    hookName,
    installed: true,
    executable: true,
    upToDate: false,
    detail: "could not read the installed hook",
    didNotRun: true,
  };
}

/**
 * Check if git directory exists
 */
export function isGitRepository(gitDir = ".git", cwd = process.cwd()): boolean {
  const gitPath = resolve(cwd, gitDir);
  return existsSync(gitPath);
}
