/**
 * `kit prove-fix` — deterministically verify that a bug fix's new/changed test(s) FAIL on the
 * base ref (proving the test actually reproduces the bug) and PASS on head (proving the fix).
 *
 * Uses a temporary detached git worktree for base so the caller's working tree is never mutated,
 * and passes argv arrays directly (no shell interpolation).
 *
 * The order is head, base, head. One head run and one base run cannot tell the fix from anything
 * else that changed between them (a service that updated itself, a file the first run left, a flaky
 * test), so a failure on base counts only when head still passes afterwards.
 */
import { copyFile, mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, posix } from "node:path";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";
import { shellSplit } from "./utils/shellSplit.js";
import { notRunReason } from "./prove-fix-not-run.js";

const TEST_FILE_RE =
  /(?:\.(?:test|spec)\.[^./]+$|(?:^|\/)(?:test_[^/]+\.py|[^/]+_test\.(?:go|rs))$)/i;

export interface ProveFixOptions {
  cwd: string;
  baseRef?: string;
  testFiles?: readonly string[];
  /** Custom test command string (parsed via shellSplit, executed without a shell). */
  command?: string;
  timeoutMs?: number;
}

export interface ProveFixReport {
  proved: boolean;
  baseRef: string;
  testFiles: string[];
  command: string[];
  headPassed: boolean;
  baseFailed: boolean;
  headExitCode: number | null;
  baseExitCode: number | null;
  /** Why no test ran on the base, so the failure there proves nothing. */
  baseNotRun?: string;
  reason: string;
}

/** Reject absolute paths, parent traversal, NUL bytes, and option-like filenames. */
export function isSafeRelativeTestPath(relPath: string): boolean {
  if (!relPath || relPath.includes("\0") || relPath.startsWith("-")) return false;
  if (isAbsolute(relPath) || /^[a-z]:/i.test(relPath)) return false;
  const parts = relPath.replaceAll("\\", "/").split("/");
  return !parts.some((p) => p === "" || p === "." || p === "..");
}

/** Reject option-like or empty git refs. */
export function isSafeGitRef(ref: string): boolean {
  return ref.length > 0 && !ref.startsWith("-") && !/[\s\0]/.test(ref);
}

/** List test files added or modified since `baseRef` in `cwd`. */
async function listChangedTestFiles(cwd: string, baseRef: string): Promise<string[]> {
  if (!isSafeGitRef(baseRef)) return [];
  const res = await execFileNoThrow(
    "git",
    ["-c", "core.fsmonitor=false", "diff", "--name-only", "--diff-filter=AM", baseRef, "--"],
    { cwd, timeout: 10_000 },
  );
  if (!res.ok) return [];
  return res.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((f) => TEST_FILE_RE.test(f) && isSafeRelativeTestPath(f));
}

function buildCommandArgv(
  customCommand: string | undefined,
  testFiles: readonly string[],
): string[] {
  if (customCommand && customCommand.trim().length > 0) {
    return shellSplit(customCommand.trim());
  }
  return [process.execPath, "--test", ...testFiles];
}

async function copyTestsIntoBase(
  cwd: string,
  baseDir: string,
  testFiles: readonly string[],
): Promise<void> {
  for (const rel of testFiles) {
    const src = join(cwd, rel);
    const dst = join(baseDir, rel);
    await mkdir(dirname(dst), { recursive: true });
    await copyFile(src, dst);
  }
  const srcModules = join(cwd, "node_modules");
  const dstModules = join(baseDir, "node_modules");
  if (existsSync(srcModules) && !existsSync(dstModules)) {
    await symlink(srcModules, dstModules).catch(() => {});
  }
}

function cleanTestEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

async function runOnDetachedBase(
  cwd: string,
  baseRef: string,
  testFiles: readonly string[],
  argv: readonly string[],
  timeoutMs: number,
): Promise<{ ok: boolean; exitCode: number | null; error?: string; notRun?: string }> {
  const parent = await mkdtemp(join(tmpdir(), "kit-prove-fix-"));
  const worktreeDir = join(parent, "base");
  let added = false;
  try {
    const add = await execFileNoThrow(
      "git",
      ["-c", "core.fsmonitor=false", "worktree", "add", "--detach", worktreeDir, baseRef],
      { cwd, timeout: 20_000 },
    );
    if (!add.ok) {
      return { ok: false, exitCode: null, error: `could not check out base '${baseRef}'` };
    }
    added = true;
    await copyTestsIntoBase(cwd, worktreeDir, testFiles);
    const run = await execFileNoThrow(argv[0], argv.slice(1), {
      cwd: worktreeDir,
      timeout: timeoutMs,
      env: cleanTestEnv(),
    });
    return { ok: run.ok, exitCode: run.exitCode, notRun: notRunReason(run) ?? undefined };
  } finally {
    if (added) {
      await execFileNoThrow(
        "git",
        ["-c", "core.fsmonitor=false", "worktree", "remove", "--force", worktreeDir],
        { cwd, timeout: 15_000 },
      ).catch(() => {});
    }
    await rm(parent, { recursive: true, force: true }).catch(() => {});
  }
}

function failReport(
  baseRef: string,
  testFiles: string[],
  command: string[],
  reason: string,
  partial: Partial<ProveFixReport> = {},
): ProveFixReport {
  return {
    proved: false,
    baseRef,
    testFiles,
    command,
    headPassed: false,
    baseFailed: false,
    headExitCode: null,
    baseExitCode: null,
    reason,
    ...partial,
  };
}

/** Prove that `testFiles` fail on `baseRef` and pass on head. */
export async function proveFix(opts: ProveFixOptions): Promise<ProveFixReport> {
  const baseRef = opts.baseRef ?? "HEAD~1";
  const timeoutMs = opts.timeoutMs ?? 60_000;
  if (!isSafeGitRef(baseRef)) {
    return failReport(baseRef, [], [], `unsafe git ref '${baseRef}'`);
  }
  const testFiles = opts.testFiles
    ? opts.testFiles.map((f) => posix.normalize(f.replaceAll("\\", "/")))
    : await listChangedTestFiles(opts.cwd, baseRef);
  if (testFiles.length === 0) {
    return failReport(baseRef, [], [], `no added/modified test files found against '${baseRef}'`);
  }
  if (!testFiles.every((f) => isSafeRelativeTestPath(f) && existsSync(join(opts.cwd, f)))) {
    return failReport(baseRef, testFiles, [], "one or more test file paths are invalid or missing");
  }
  const argv = buildCommandArgv(opts.command, testFiles);
  if (argv.length === 0) {
    return failReport(baseRef, testFiles, [], "empty test command");
  }
  const runHead = () =>
    execFileNoThrow(argv[0], argv.slice(1), {
      cwd: opts.cwd,
      timeout: timeoutMs,
      env: cleanTestEnv(),
    });
  const head = await runHead();
  if (!head.ok) {
    return failReport(baseRef, testFiles, argv, `tests failed on head (exit ${head.exitCode})`, {
      headExitCode: head.exitCode,
    });
  }
  const base = await runOnDetachedBase(opts.cwd, baseRef, testFiles, argv, timeoutMs);
  if (base.error) {
    return failReport(baseRef, testFiles, argv, base.error, {
      headPassed: true,
      headExitCode: head.exitCode,
    });
  }
  if (base.notRun) {
    const reason =
      `NOT proved: the test(s) could not run on ${baseRef} (${base.notRun}), so nothing shows that they catch the bug. ` +
      "Test through code the base already has, or pass a --cmd that also builds";
    return failReport(baseRef, testFiles, argv, reason, {
      headPassed: true,
      headExitCode: head.exitCode,
      baseExitCode: base.exitCode,
      baseNotRun: base.notRun,
    });
  }
  const ran = { headPassed: true, headExitCode: head.exitCode, baseExitCode: base.exitCode };
  if (base.ok) {
    const reason = `NOT proved: test(s) already passed on ${baseRef} (exit 0) — test does not reproduce the bug`;
    return failReport(baseRef, testFiles, argv, reason, ran);
  }
  return confirmOnHead(await runHead(), failReport(baseRef, testFiles, argv, "", ran));
}

/** The verdict after base failed: proved only when head passed once more. */
function confirmOnHead(
  again: { ok: boolean; exitCode: number | null },
  ran: ProveFixReport,
): ProveFixReport {
  if (again.ok) {
    const reason = `proved: test(s) failed on ${ran.baseRef} (exit ${ran.baseExitCode}) and passed on head, before and after`;
    return { ...ran, proved: true, baseFailed: true, reason };
  }
  const reason =
    `NOT proved: the test(s) passed on head, then failed there (exit ${again.exitCode}) once ${ran.baseRef} had run, ` +
    "so something other than the fix decides the result. Make the test independent of earlier runs and of its surroundings";
  return { ...ran, headPassed: false, headExitCode: again.exitCode, baseFailed: true, reason };
}
