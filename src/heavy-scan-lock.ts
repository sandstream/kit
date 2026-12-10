/**
 * One heavy scan at a time on this machine.
 *
 * Several agent sessions run `kit check` and the pre-push gate at once, and each one started
 * Semgrep, trufflehog and Trivy over the whole repository. On one Mac that was semgrep-core at
 * 700 % and trufflehog at 275 % CPU, 103 °C and the fan at 6000 rpm. The scans do not get faster
 * in parallel; they compete for the same cores.
 *
 * So a heavy scan takes a lock file first (`~/.kit/locks/heavy-scan.json`). A second process
 * waits until the first is done. The lock is released when the scan ends, also when it throws.
 * A lock whose process is gone, or that is older than `STALE_MS`, is taken over. A process that
 * already holds the lock runs nested scans at once (kit check runs several in one process).
 * After `maxWaitMs` the scan runs anyway: a wait that never ends would be a gate that never
 * answers.
 *
 * Off in CI (one job, one runner) and with `KIT_HEAVY_SCAN_LOCK=off` (the test runner sets it).
 */
import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const STALE_MS = 30 * 60_000;
const POLL_MS = 2_000;
const DEFAULT_MAX_WAIT_MS = 10 * 60_000;

interface Holder {
  pid: number;
  label: string;
  at: number;
}

export interface LockDeps {
  path: string;
  pid: number;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  alive: (pid: number) => boolean;
  maxWaitMs: number;
  /** Told once when the scan has to wait, so a person knows why nothing happens. */
  onWait?: (holder: Holder) => void;
}

export function heavyScanLockPath(
  home: string = homedir(),
  env: Record<string, string | undefined> = process.env,
): string {
  return join(env.KIT_AUDIT_ANCHOR_DIR ?? join(home, ".kit"), "locks", "heavy-scan.json");
}

function readHolder(path: string): Holder | null {
  try {
    const h = JSON.parse(readFileSync(path, "utf-8")) as Partial<Holder>;
    if (typeof h.pid !== "number" || typeof h.at !== "number") return null;
    return { pid: h.pid, label: String(h.label ?? ""), at: h.at };
  } catch {
    return null;
  }
}

/** Create the lock file only if it does not exist. True when this process now holds it. */
function tryCreate(path: string, holder: Holder): boolean {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch {
    return false;
  }
  try {
    writeSync(fd, JSON.stringify(holder));
  } finally {
    closeSync(fd);
  }
  return true;
}

function removeIf(path: string, holder: Holder | null): void {
  // Only the lock this process saw: another process may have taken it over in between.
  const now = readHolder(path);
  if (holder === null ? now === null : now?.pid === holder.pid && now.at === holder.at) {
    try {
      unlinkSync(path);
    } catch {
      /* already gone */
    }
  }
}

/** Acquire, or null when this process already holds the lock (nested scan) or the wait ran out. */
async function acquire(label: string, deps: LockDeps): Promise<Holder | null> {
  mkdirSync(dirname(deps.path), { recursive: true });
  const start = deps.now();
  let told = false;
  for (;;) {
    const mine = { pid: deps.pid, label, at: deps.now() };
    if (tryCreate(deps.path, mine)) return mine;
    const holder = readHolder(deps.path);
    if (holder?.pid === deps.pid) return null;
    if (holder === null || !deps.alive(holder.pid) || deps.now() - holder.at > STALE_MS) {
      removeIf(deps.path, holder);
      continue;
    }
    if (deps.now() - start >= deps.maxWaitMs) return null;
    if (!told) {
      deps.onWait?.(holder);
      told = true;
    }
    await deps.sleep(POLL_MS);
  }
}

/** Run `fn` while holding the machine-wide heavy-scan lock. */
export async function withHeavyScanLock<T>(
  label: string,
  fn: () => Promise<T>,
  deps?: Partial<LockDeps>,
): Promise<T> {
  if (!deps && (process.env.CI || process.env.KIT_HEAVY_SCAN_LOCK === "off")) return fn();
  const d: LockDeps = {
    path: heavyScanLockPath(),
    pid: process.pid,
    now: () => Date.now(),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    alive: (pid) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch (err) {
        return (err as NodeJS.ErrnoException).code === "EPERM";
      }
    },
    maxWaitMs: DEFAULT_MAX_WAIT_MS,
    onWait: (h) =>
      process.stderr.write(
        `kit: waiting for another heavy scan on this machine (${h.label || "scan"}, pid ${h.pid})\n`,
      ),
    ...deps,
  };
  let held: Holder | null = null;
  try {
    held = await acquire(label, d);
  } catch {
    held = null; // a lock kit cannot take never blocks the scan
  }
  try {
    return await fn();
  } finally {
    if (held) removeIf(d.path, held);
  }
}

/** `execFileNoThrow` for a heavy scanner, under the machine-wide lock. */
export async function heavyExec(
  label: string,
  ...args: Parameters<typeof execFileNoThrow>
): ReturnType<typeof execFileNoThrow> {
  return withHeavyScanLock(label, () => execFileNoThrow(...args));
}
