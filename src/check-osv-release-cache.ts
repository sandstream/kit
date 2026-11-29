import { createHash } from "node:crypto";
import {
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve, sep } from "node:path";
import { isOsvReleaseAdvisoryId, MAX_OSV_RELEASE_IDS } from "./check-osv-release.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { withSqliteMutex } from "./sqlite-mutex.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { sameIdentity } from "./utils/same-file.js";

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_TTL_MS = 7 * DAY_MS;
const MAX_CACHE_BYTES = 112 * 1024;
const CACHE_DIRECTORY = "osv-release-cache-v1";
const MAX_SCOPE_LENGTH = 512;
const CACHE_MISS = "no cached OSV advisory answer for this release and artifact";

type CacheLocation = { home?: string; now?: number };
type CacheReadOptions = CacheLocation & { ttlMs?: number };
type CacheWriteOptions = CacheLocation & { partial?: boolean; wallNow?: () => number };
type PartialGap = { status: "partial"; reason: string };
type CacheRead =
  { ids: string[]; gap?: PartialGap } | { gap: ScannerGap | { status: "stale"; reason: string } };
type CacheRecord = { v: 1; key: string; fetchedAtMs: number } & (
  { ids: string[]; partial?: undefined } | { ids: Record<string, number>; partial: true }
);
type Storage = { directory: string; observation: BigIntStats; uid: bigint };

export function osvReleaseCacheKey(
  ecosystem: string,
  name: string,
  version: string,
  sha256: string,
): string {
  return JSON.stringify([ecosystem, name, version, sha256]);
}

function validKey(value: unknown): value is string {
  if (typeof value !== "string" || value.length > MAX_SCOPE_LENGTH) return false;
  try {
    const scope: unknown = JSON.parse(value);
    if (!Array.isArray(scope) || scope.length !== 4) return false;
    const [ecosystem, name, version, sha256] = scope as unknown[];
    const fields = [ecosystem, name, version];
    return (
      fields.every(
        (field) =>
          typeof field === "string" && /^[ -~]{1,256}$/u.test(field) && field.trim() === field,
      ) &&
      typeof sha256 === "string" &&
      /^[a-f0-9]{64}$/u.test(sha256) &&
      JSON.stringify(scope) === value
    );
  } catch {
    return false;
  }
}

function validIds(value: unknown): value is string[] {
  if (!Array.isArray(value) || value.length > MAX_OSV_RELEASE_IDS) return false;
  for (const id of value) {
    if (!isOsvReleaseAdvisoryId(id)) return false;
  }
  return new Set(value).size === value.length;
}

function validTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function partialIds(value: unknown, fetchedAtMs: number): value is Record<string, number> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const entries = Object.entries(value);
  return (
    entries.length <= MAX_OSV_RELEASE_IDS &&
    entries.some(([, time]) => time === fetchedAtMs) &&
    entries.every(
      ([id, time]) => isOsvReleaseAdvisoryId(id) && validTime(time) && time <= fetchedAtMs,
    )
  );
}

function parseRecord(raw: Buffer): CacheRecord | undefined {
  const record = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(raw),
  ) as Partial<CacheRecord> | null;
  if (!record || record.v !== 1 || !validKey(record.key) || !validTime(record.fetchedAtMs))
    return undefined;
  const base = { v: 1 as const, key: record.key, fetchedAtMs: record.fetchedAtMs };
  const fields = Object.keys(record).length;
  if (record.partial === true && fields === 5 && partialIds(record.ids, record.fetchedAtMs))
    return { ...base, partial: true, ids: record.ids };
  if (record.partial === undefined && fields === 4 && validIds(record.ids))
    return { ...base, ids: record.ids };
  return undefined;
}

function ensureDirectory(path: string): void {
  try {
    mkdirSync(path, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
}

function observeOwnedDirectory(
  path: string,
  owner: bigint,
  forbiddenMode: bigint,
  create: boolean,
): BigIntStats | undefined {
  if (create) ensureDirectory(path);
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (stat && (!stat.isDirectory() || stat.uid !== owner || (stat.mode & forbiddenMode) !== 0n))
    throw new Error("OSV cache directory lacks the required owner or permissions");
  return stat;
}

function observeStorage(home: string, create = false): Storage | undefined {
  const uid = process.getuid?.();
  if (uid === undefined || !isAbsolute(home) || home.split(sep).includes(".."))
    throw new Error("OSV cache needs a supported absolute Kit home");
  const base = resolve(home);
  const owner = BigInt(uid);
  if (!observeOwnedDirectory(base, owner, 0o022n, create)) return undefined;
  const directory = join(base, CACHE_DIRECTORY);
  const observation = observeOwnedDirectory(directory, owner, 0o077n, create);
  if (!observation) return undefined;
  return { directory, observation, uid: owner };
}

function unchangedStorage(storage: Storage): boolean {
  const current = lstatSync(storage.directory, { bigint: true, throwIfNoEntry: false });
  return (
    !!current &&
    sameIdentity(storage.observation, current) &&
    current.mode === storage.observation.mode &&
    current.uid === storage.uid
  );
}

function existingEntry(path: string, storage: Storage): BigIntStats | undefined {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (
    stat &&
    (!stat.isFile() ||
      stat.uid !== storage.uid ||
      stat.nlink !== 1n ||
      (stat.mode & 0o7777n) !== 0o600n)
  )
    throw new Error("OSV cache entry is not a private regular file");
  return stat;
}

function entryPath(storage: Storage, key: string): string {
  // One exact-scope record per bucket bounds the cache to 256 files. A collision is a miss.
  const bucket = createHash("sha256").update(key).digest("hex").slice(0, 2);
  return join(storage.directory, bucket + ".json");
}

async function withCacheWriter(storage: Storage, write: () => boolean): Promise<boolean> {
  // Use an OS lock that is released when the writer exits, including on a crash.
  const canonical = realpathSync.native(storage.directory);
  const observedDirectory = lstatSync(canonical, { bigint: true, throwIfNoEntry: false });
  if (!sameIdentity(storage.observation, observedDirectory)) return false;
  const lock = join(canonical, ".writer.sqlite");
  try {
    closeSync(openSync(lock, "wx", 0o600));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const observed = existingEntry(lock, storage);
  if (!observed) return false;
  return withSqliteMutex(
    lock,
    async () =>
      sameIdentity(observed, existingEntry(lock, storage)) && unchangedStorage(storage) && write(),
  );
}

function gap(status: "missing" | "malformed" | "stale" | "unavailable", reason: string): CacheRead {
  return { gap: { status, reason } };
}

function recoveredPartial(record: CacheRecord & { partial: true }, now: number, ttlMs: number) {
  return {
    ids: Object.entries(record.ids)
      .filter(([, observed]) => now - observed < ttlMs)
      .map(([id]) => id),
    gap: { status: "partial" as const, reason: "cached OSV advisory answer was incomplete" },
  };
}

function decodeCurrentRecord(raw: Buffer, key: string, now: number, ttlMs: number): CacheRead {
  try {
    const record = parseRecord(raw);
    if (!record || record.fetchedAtMs > now)
      return gap("malformed", "OSV release cache record has invalid data or a future timestamp");
    if (record.key !== key) return gap("missing", CACHE_MISS);
    if (now - record.fetchedAtMs >= ttlMs)
      return gap("stale", "cached OSV advisory answer is older than the freshness limit");
    return record.partial ? recoveredPartial(record, now, ttlMs) : { ids: record.ids };
  } catch {
    return gap("malformed", "OSV release cache record could not be decoded");
  }
}

/** Read current local evidence. The machine user owns this cache; records are not signed. */
export function readOsvReleaseCache(
  key: string,
  { home = join(homedir(), ".kit"), now = Date.now(), ttlMs = DAY_MS }: CacheReadOptions = {},
): CacheRead {
  if (!validKey(key) || !validTime(now) || !validTime(ttlMs) || ttlMs > MAX_TTL_MS)
    return gap("unavailable", "OSV release cache scope or freshness settings are invalid");
  let raw: Buffer | null;
  try {
    const storage = observeStorage(home);
    if (!storage) return gap("missing", CACHE_MISS);
    const path = entryPath(storage, key);
    const expected = existingEntry(path, storage);
    if (!expected) return gap("missing", CACHE_MISS);
    raw = readRegularFileBytesIfPresent(path, MAX_CACHE_BYTES, expected);
    if (!unchangedStorage(storage)) return gap("unavailable", "OSV release cache changed");
  } catch {
    return gap("unavailable", "OSV release cache could not be read safely");
  }
  return raw ? decodeCurrentRecord(raw, key, now, ttlMs) : gap("missing", CACHE_MISS);
}

function previousRecord(
  path: string,
  storage: Storage,
  key: string,
  wallTime: number,
): CacheRecord | undefined {
  const expected = existingEntry(path, storage);
  if (!expected || expected.size > BigInt(MAX_CACHE_BYTES)) return undefined;
  const raw = readRegularFileBytesIfPresent(path, MAX_CACHE_BYTES, expected);
  if (!raw) return undefined;
  try {
    const record = parseRecord(raw);
    return record?.key === key && record.fetchedAtMs <= wallTime ? record : undefined;
  } catch {
    // A fresh answer can replace a malformed record in an otherwise safe file.
    return undefined;
  }
}

function combinePartialRecord(
  key: string,
  ids: string[],
  now: number,
  previous?: CacheRecord,
): CacheRecord {
  const fetchedAtMs = Math.max(now, previous?.fetchedAtMs ?? 0);
  const known = new Map<string, number>();
  if (previous) {
    const observedIds: [string, number][] = previous.partial
      ? Object.entries(previous.ids)
      : previous.ids.map((id) => [id, previous.fetchedAtMs]);
    for (const [id, time] of observedIds) {
      if (fetchedAtMs - time < MAX_TTL_MS) known.set(id, time);
    }
  }
  for (const id of ids) {
    if (fetchedAtMs - now < MAX_TTL_MS) known.set(id, Math.max(now, known.get(id) ?? 0));
  }
  const entries = [...known];
  if (entries.length > MAX_OSV_RELEASE_IDS) entries.sort((first, second) => second[1] - first[1]);
  return {
    v: 1,
    key,
    fetchedAtMs,
    partial: true,
    ids: Object.fromEntries(entries.slice(0, MAX_OSV_RELEASE_IDS)),
  };
}

function publish(storage: Storage, path: string, record: CacheRecord): boolean {
  // The writer lock lets the next writer reclaim a private stage after an interrupted write.
  const temporary = join(storage.directory, ".staged-osv-release");
  if (existingEntry(temporary, storage)) unlinkSync(temporary);
  let staged = false;
  try {
    const fd = openSync(temporary, "wx", 0o600);
    staged = true;
    try {
      writeFileSync(fd, JSON.stringify(record));
    } finally {
      closeSync(fd);
    }
    if (!unchangedStorage(storage)) return false;
    renameSync(temporary, path);
    staged = false;
    return true;
  } finally {
    if (staged && unchangedStorage(storage)) unlinkSync(temporary);
  }
}

/** Save a complete exact-scope answer or the confirmed IDs from a partial lookup. */
export async function writeOsvReleaseCache(
  key: string,
  ids: string[],
  {
    home = join(homedir(), ".kit"),
    now = Date.now(),
    partial,
    wallNow = Date.now,
  }: CacheWriteOptions = {},
): Promise<boolean> {
  if (!validKey(key) || !validIds(ids) || !validTime(now) || (partial && ids.length === 0))
    return false;
  try {
    const storage = observeStorage(home, true);
    if (!storage) return false;
    const path = entryPath(storage, key);
    return await withCacheWriter(storage, () => {
      // Query start orders concurrent observations. Current wall time rejects malformed records.
      const wallTime = wallNow();
      if (!validTime(wallTime) || now > wallTime) return false;
      const previous = previousRecord(path, storage, key, wallTime);
      if (previous && previous.fetchedAtMs > now && !(partial && previous.partial)) return false;
      if (previous?.partial && previous.fetchedAtMs === now && !partial) return false;
      const record: CacheRecord = partial
        ? combinePartialRecord(key, ids, now, previous)
        : { v: 1, key, fetchedAtMs: now, ids };
      return publish(storage, path, record);
    });
  } catch {
    // An unsafe or unwritable cache leaves the current online answer usable by its caller.
    return false;
  }
}
