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
import type { kitConfig } from "./config.js";
import {
  readCliLock,
  readkitMeta,
  readSkillsLock,
  updateCliLock,
  updateSkillsLock,
} from "./lock.js";
import { runStep } from "./output.js";
import { c } from "./utils/colors.js";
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

/**
 * The installed Node stops init only when it is a security problem: kit check's failing
 * `runtime: node` row (end of life, or a missing security release), read from the cache only.
 */
export async function initRuntimeGate(): Promise<boolean> {
  const runtime = await initRuntimeVerdict(process.cwd());
  if (runtime.stop) {
    console.log(`${c.red}✗ ${runtime.stop.name}: ${runtime.stop.detail}${c.reset}`);
    if (runtime.stop.suggestion) console.log(`${c.dim}  ${runtime.stop.suggestion}${c.reset}`);
    console.log(
      `${c.red}kit init stopped: the installed Node.js has a known security problem.${c.reset}`,
    );
    return false;
  }
  if (runtime.note) {
    console.log(`${c.yellow}! ${runtime.note.name}: ${runtime.note.detail}${c.reset}\n`);
  }
  return true;
}

/** Generate the lock files from `.kit.toml` when neither exists yet. */
export async function ensureInitLocks(config: kitConfig): Promise<void> {
  const kitMeta = await readkitMeta();
  const skillsLock = await readSkillsLock();
  const cliLock = await readCliLock();

  if (kitMeta) {
    console.log(`${c.dim}kit: ${kitMeta.name}@${kitMeta.version}${c.reset}\n`);
  }
  if (skillsLock || cliLock) return;

  console.log(`${c.yellow}No lock files found.${c.reset}`);
  console.log(`${c.dim}Generating lock files from .kit.toml...${c.reset}\n`);
  await generateInitLocks(config, kitMeta);
  console.log();
}

/** Write the skills and CLI locks from `.kit.toml`. A pin mismatch warns and writes no CLI lock. */
async function generateInitLocks(
  config: kitConfig,
  kitMeta: Awaited<ReturnType<typeof readkitMeta>>,
): Promise<void> {
  let pinWarnings: string[] = [];
  await runStep("generate lock files", async () => {
    const skills: Record<string, string> = {};
    if (config.skills?.required) {
      Object.assign(skills, config.skills.required);
    }
    if (config.skills?.optional) {
      Object.assign(skills, config.skills.optional);
    }

    await updateSkillsLock(
      skills,
      kitMeta?.name ? `${kitMeta.name}@${kitMeta.version}` : undefined,
    );

    const tools: Record<
      string,
      { version: string; source: "mise" | "npm" | "pip" | "manual"; auth?: string }
    > = {};
    if (config.tools) {
      // See fix.ts: the version and source are measured, not the declared string and a
      // hardcoded "mise" (#500). A pin mismatch is a warning, and no cli-lock.json is written.
      const lock = await initLockEntries(config.tools);
      pinWarnings = lock.warnings;
      if (lock.entries === null) return;
      Object.assign(tools, lock.entries);
    }

    await updateCliLock(tools);
  });
  for (const warning of pinWarnings) {
    console.log(`  ${c.yellow}!${c.reset} ${warning}; cli-lock.json not generated`);
  }
}
