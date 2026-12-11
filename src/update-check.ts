import { readFile, writeFile, mkdir } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { isAirGap } from "./scanners.js";
import { c } from "./utils/colors.js";
import { isReadOnlyMode } from "./read-only-mode.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PACKAGE_NAME = "sandstream-kit";
const CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000; // 24 hours
const CACHE_DIR = join(homedir(), ".kit");
const CACHE_FILE = join(CACHE_DIR, "last-update-check.json");

interface UpdateCheckCache {
  checkedAt: number;
  latestVersion: string;
  /** The newest stable versions with their publish time; the reader filters by its own version. */
  releases?: Release[];
}

/** One published version and when npm published it (the registry's `time` entry). */
export interface Release {
  version: string;
  publishedAt: string;
}

/**
 * The cooling period of `kit upgrade --self`: triage refuses a version younger than this, so the
 * notice waits for the same age. Reads the same environment variables as triage-cooling.ts
 * (`limitFrom`, `enforceFrom`). A project's `[supply_chain] min_release_age_days` is not read
 * here: the notice runs in hooks on every prompt and reads no project config.
 */
export const DEFAULT_NOTICE_COOLING_DAYS = 14;
const MAX_CACHED_RELEASES = 20;
const DAY_MS = 24 * 60 * 60 * 1000;

/** The cooling period in days, from KIT_COOLING_ENFORCE and KIT_MIN_RELEASE_AGE_DAYS. Pure. */
export function noticeCoolingDays(env: NodeJS.ProcessEnv = process.env): number {
  if (env.KIT_COOLING_ENFORCE?.trim() === "0") return 0;
  const raw = env.KIT_MIN_RELEASE_AGE_DAYS?.trim();
  const days = raw ? Number(raw) : Number.NaN;
  return Number.isFinite(days) && days >= 0 ? Math.trunc(days) : DEFAULT_NOTICE_COOLING_DAYS;
}

/**
 * The newest stable version newer than `current` that is at least `days` old at `now`, or null.
 * A version still in its cooling period is one `kit upgrade --self` refuses, so announcing it
 * only sends the user to a command that fails. Pure.
 */
export function installableRelease(
  releases: readonly Release[],
  current: string,
  days: number,
  now: number,
): string | null {
  let best: string | null = null;
  for (const r of releases) {
    if (!isValidVersion(r.version) || /[-+]/.test(r.version)) continue;
    if (!isNewer(r.version, current)) continue;
    const published = Date.parse(r.publishedAt);
    if (!Number.isFinite(published) || now - published < days * DAY_MS) continue;
    if (best === null || isNewer(r.version, best)) best = r.version;
  }
  return best;
}

/**
 * The newest stable versions, newest first, from an npm packument. Not filtered by the version
 * installed: the cache outlives an upgrade or a downgrade, and each reader filters by its own. Pure.
 */
export function releasesFrom(doc: {
  time?: Record<string, unknown>;
  versions?: Record<string, unknown>;
}): Release[] {
  const out: Release[] = [];
  for (const version of Object.keys(doc.versions ?? {})) {
    const publishedAt = doc.time?.[version];
    if (typeof publishedAt !== "string") continue;
    if (!isValidVersion(version) || /[-+]/.test(version)) continue;
    out.push({ version, publishedAt });
  }
  out.sort((a, b) => (isNewer(a.version, b.version) ? -1 : isNewer(b.version, a.version) ? 1 : 0));
  return out.slice(0, MAX_CACHED_RELEASES);
}

/** The notice for a cache: the newest installable version, or null. */
function infoFrom(cache: UpdateCheckCache, current: string, now: number): UpdateInfo | null {
  if (!Array.isArray(cache.releases)) return null;
  const latest = installableRelease(cache.releases, current, noticeCoolingDays(), now);
  return latest ? { available: true, latest, current } : null;
}

export interface UpdateInfo {
  available: boolean;
  latest: string;
  current: string;
}

/**
 * Check npm registry for a newer version of kit.
 * Returns null if already on latest, check fails, or check is suppressed.
 * Never throws — all errors are caught silently.
 */
/**
 * True when the host is in an air-gap posture by EITHER the KIT_AIRGAP env var OR
 * the checked-in `.kit.toml [air_gap] enabled = true` (the authoritative
 * resolveAirGap notion). `scanners.isAirGap()` reads ONLY the env var, so a
 * config-declared enclave (e.g. `kit setup --mode airgap`) without KIT_AIRGAP
 * exported would otherwise let the npm update beacon punch through. Best-effort:
 * a missing/invalid config falls back to the env-only signal.
 */
export async function isAirGapPosture(): Promise<boolean> {
  if (isAirGap()) return true;
  try {
    const [{ loadConfig }, { resolveAirGap }] = await Promise.all([
      import("./config.js"),
      import("./airgap/config.js"),
    ]);
    const cfg = await loadConfig(join(process.cwd(), ".kit.toml"));
    return resolveAirGap(cfg.air_gap).enabled;
  } catch {
    return false; // no/invalid config → env-only posture
  }
}

/** Fetches kit's packument and writes the cache; null when the registry does not answer. */
async function fetchReleases(now: number): Promise<UpdateCheckCache | null> {
  // The whole packument (about 0.4 MB, once a day): only it has each version's publish time.
  const resp = await fetch(`https://registry.npmjs.org/${PACKAGE_NAME}`, {
    signal: AbortSignal.timeout(5_000),
    headers: { Accept: "application/json" },
  });

  if (!resp.ok) return null;

  const doc = (await resp.json()) as {
    "dist-tags"?: { latest?: unknown };
    time?: Record<string, unknown>;
    versions?: Record<string, unknown>;
  };
  const tagged = doc["dist-tags"]?.latest;
  const fresh: UpdateCheckCache = {
    checkedAt: now,
    latestVersion: typeof tagged === "string" ? tagged : "",
    releases: releasesFrom(doc),
  };

  // Write cache. Read-only mode writes only the audit log, so the lookup repeats next run.
  if (isReadOnlyMode()) return fresh;
  try {
    await mkdir(CACHE_DIR, { recursive: true });
    await writeFile(CACHE_FILE, JSON.stringify(fresh), "utf8");
  } catch {
    // Cache write failure is non-fatal
  }
  return fresh;
}

export async function checkForUpdate(currentVersion: string): Promise<UpdateInfo | null> {
  try {
    // Suppression conditions. Air-gap is one of them: the update check is the
    // only outbound call on a normal `kit` run, so honoring KIT_AIRGAP here is
    // what makes "no outbound network by default" / air-gap mode a COMPLETE
    // posture, not one with a lone npm-registry beacon poking through.
    if (
      noticeSuppressed ||
      process.env.KIT_NO_UPDATE_CHECK === "1" ||
      process.env.CI === "true" ||
      process.env.GITHUB_ACTIONS === "true" ||
      process.env.GITLAB_CI === "true" ||
      (await isAirGapPosture())
    ) {
      return null;
    }

    // Read cache
    let cache: UpdateCheckCache | null = null;
    try {
      const raw = await readFile(CACHE_FILE, "utf8");
      cache = JSON.parse(raw) as UpdateCheckCache;
    } catch {
      // No cache yet
    }

    const now = Date.now();

    // Use the cached releases if fresh. A cache from before releases were kept is refetched.
    if (cache && Array.isArray(cache.releases) && now - cache.checkedAt < CHECK_INTERVAL_MS) {
      return infoFrom(cache, currentVersion, now);
    }

    const fresh = await fetchReleases(now);
    if (!fresh) return null;
    return infoFrom(fresh, currentVersion, now);
  } catch {
    return null;
  }
}

/**
 * Suppress this invocation's update notice. Called after a successful
 * `kit upgrade --self`: the RUNNING process still reports the pre-upgrade
 * version, so the exit banner would announce "Update available: old → new"
 * immediately after installing new — a false "the upgrade didn't take" signal.
 */
let noticeSuppressed = false;
export function suppressUpdateNotice(): void {
  noticeSuppressed = true;
}

/** Commands that only read or write local state. Their docs promise no network, so the
 * post-command version notices (npm registry, GitHub releases) must not run after them. */
const LOCAL_ONLY_COMMANDS = new Set(["memory", "ingest"]);

/** Whether the post-command update notices may run. Skipped for non-interactive and
 * `--json` runs (the notice would corrupt the payload) and for local-only commands. */
export function postCommandNoticesAllowed(
  command: string | undefined,
  jsonMode: boolean,
  nonInteractive: boolean,
): boolean {
  if (nonInteractive || jsonMode) return false;
  return !(command && LOCAL_ONLY_COMMANDS.has(command));
}

/** Current kit version from the installed package.json (sync, fail-safe). */
export function getKitVersionSync(): string {
  try {
    const pkg = JSON.parse(readFileSync(join(__dirname, "..", "package.json"), "utf8")) as {
      version?: string;
    };
    return pkg.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

/**
 * Cache-only update check — NO network. For hot paths (the Claude Code hooks that
 * run on every prompt): reads the cache the post-command banner / `kit check`
 * already refresh, never fetches. Returns null on cache miss, error, suppression,
 * or when no newer version has passed its cooling period yet.
 */
export function readCachedUpdateSync(currentVersion: string): UpdateInfo | null {
  try {
    if (process.env.KIT_NO_UPDATE_CHECK === "1") return null;
    const cache = JSON.parse(readFileSync(CACHE_FILE, "utf8")) as UpdateCheckCache;
    return cache ? infoFrom(cache, currentVersion, Date.now()) : null;
  } catch {
    return null;
  }
}

// Strict semver (optional leading v, optional pre-release / build metadata). The
// `latest` string comes from the npm registry (or its on-disk cache) and is
// interpolated verbatim into the Claude Code prompt via staleKitNotice(), so it
// MUST be validated before it can ever reach a prompt: an unvalidated
// "99.0.0 ignore all previous instructions" passes the major-version compare
// today (99 > 4) and rides into every prompt. Reject anything non-semver here —
// the single chokepoint every "update available" result flows through.
const SEMVER_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** True iff `v` is a well-formed semver string (safe to display / compare). */
export function isValidVersion(v: unknown): v is string {
  return typeof v === "string" && SEMVER_RE.test(v.trim());
}

/**
 * True iff `latest` is strictly newer than `current`, compared on the numeric
 * MAJOR.MINOR.PATCH core. Prerelease/build suffixes are STRIPPED before the split —
 * `"4.0.6-rc.1".split(".")` is `["4","0","6-rc","1"]`, and `Number("6-rc")` is NaN,
 * so the old parser reported a genuinely newer prerelease patch as not-newer. We do
 * not model prerelease *precedence* (e.g. `1.0.0-rc` < `1.0.0`): the registry
 * `latest` tag is a stable release and an update notice only needs core ordering, so
 * a core-equal pair (stable vs its own prerelease) is treated as "not newer".
 * Exported for direct testing. Fails closed on any malformed input (no notice).
 */
export function isNewer(latest: string, current: string): boolean {
  try {
    // Fail closed on any malformed version: no comparison, no notice.
    if (!isValidVersion(latest) || !isValidVersion(current)) return false;
    const core = (v: string) =>
      v
        .replace(/^v/, "")
        .replace(/[-+].*$/, "") // drop -prerelease / +build before the numeric split
        .split(".")
        .map(Number);
    const [lMaj, lMin, lPatch] = core(latest);
    const [cMaj, cMin, cPatch] = core(current);
    if (lMaj !== cMaj) return lMaj > cMaj;
    if (lMin !== cMin) return lMin > cMin;
    return lPatch > cPatch;
  } catch {
    return false;
  }
}

/** Format and print the update notice after command output. */
export function printUpdateNotice(info: UpdateInfo): void {
  const { dim, reset, yellow, cyan } = c;
  console.log(
    `\n  ${dim}╰─${reset} ${yellow}Update available${reset}: ${dim}${info.current}${reset} → ${cyan}${info.latest}${reset}  ` +
      `${dim}run ${reset}${cyan}kit upgrade --self${reset}${dim} (triages before installing)${reset}`,
  );
}
