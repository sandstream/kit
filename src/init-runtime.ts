/**
 * What `kit init` does about the installed runtime. A Node that does not satisfy the project's
 * engines field or version file is a warning: init goes on, and writes no `cli-lock.json`, as
 * `kit fix` does, because a lock that contradicts its declaration reads as in sync while it is not.
 * init stops only when the installed Node is itself a security problem, and the test for that is
 * `kit check`'s own `runtime: node` row: an end-of-life major (the nodejs/Release schedule), or a
 * newer patch of the installed line whose release notes name a security release or a CVE. The
 * release data is read from the cache only (filled by `kit upstream check` or `kit check
 * --online`, at most a day old), so init opens no socket; without that data the row is unverified,
 * a warning, and init goes on.
 */
import { checkRuntimes, type RuntimeCheckDeps } from "./check-runtimes.js";
import type { SecurityCheckResult } from "./check-security.js";
import { isLockMismatchError, resolveLockEntries } from "./tool-inventory.js";

export type LockEntries = Awaited<ReturnType<typeof resolveLockEntries>>;

export interface InitLock {
  /** The entries to write, or null when a pin mismatch means no lock is written. */
  entries: LockEntries | null;
  /** One line per tool whose installed version misses its pin. */
  warnings: string[];
}

/** Lock entries for `[tools]`; a pin mismatch comes back as warnings instead of an error. */
export async function initLockEntries(
  declared: Record<string, string>,
  resolve: (declared: Record<string, string>) => Promise<LockEntries> = resolveLockEntries,
): Promise<InitLock> {
  try {
    return { entries: await resolve(declared), warnings: [] };
  } catch (err) {
    if (!isLockMismatchError(err)) throw err;
    return {
      entries: null,
      warnings: err.mismatches.map(
        (m) => `${m.name}: installed ${m.installed} does not satisfy ${m.required}`,
      ),
    };
  }
}

export interface InitRuntimeVerdict {
  /** The failing `runtime: node` row: init stops. */
  stop: SecurityCheckResult | null;
  /** A warning row (unverified, or a plain patch): init prints it and goes on. */
  note: SecurityCheckResult | null;
}

/** `kit check`'s `runtime: node` row for this project, read from the cache only. */
export async function initRuntimeVerdict(
  root: string,
  deps: Omit<RuntimeCheckDeps, "online" | "ids"> = {},
): Promise<InitRuntimeVerdict> {
  const rows = await checkRuntimes(root, { ...deps, online: false, ids: ["node"] });
  const row = rows.find((r) => r.name === "runtime: node") ?? null;
  return {
    stop: row?.status === "fail" ? row : null,
    note: row?.status === "warn" ? row : null,
  };
}
