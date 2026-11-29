/**
 * Known advisories per direct dependency, so the heavy source of them is visible.
 *
 * The one fact this asks the network for is the list of advisories OSV holds for each package and
 * version in the lockfile. Everything else (the closure of a direct dependency, the counts) is
 * computed here from the graph. Nothing is sent but package names and versions.
 *
 * The answers are cached for 24 hours under `~/.kit`. In an air gap nothing is fetched and only the
 * cache is read. A lookup that cannot finish says so; it never reads as "no advisories".
 */
import { randomUUID } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  openSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { scannerRecord } from "./check-scanner-evidence.js";
import {
  isDependencyAdvisoryId,
  MAX_DEPENDENCY_ADVISORY_IDS,
  queryDependencyAdvisoryBatch,
  type BatchAdvisoryObservation,
} from "./dependency-surface-osv-batch.js";
import type { DepGraph } from "./dependency-surface.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { withSqliteMutex } from "./sqlite-mutex.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";
import { readCappedBody } from "./utils/readCappedBody.js";

const BATCH = 1000;
const TTL_MS = 24 * 3_600_000;
const MAX_CACHE_ENTRIES = 20_000;
const MAX_BYTES = 32 * 1024 * 1024;
type AdvisoryGapStatus = "missing" | "malformed" | "partial" | "stale" | "unavailable";

export interface PackageRef {
  name: string;
  version: string;
}

export interface AdvisoryDeps {
  /** POST a JSON body and return the response body, or throw. */
  post: (url: string, body: string) => Promise<string>;
  now: () => number;
  readCache: () => string | null;
  writeCache: (raw: string, updated?: ReadonlySet<string>) => void | Promise<void>;
  /** Air gap: no request at all. */
  offline: boolean;
}

export interface AdvisoryResult {
  /** `name@version` to advisory ids. A package with none is absent. */
  found: Map<string, string[]>;
  /** False when some package could not be looked up. Then `found` may be missing advisories. */
  checked: boolean;
  note?: string;
  evidenceStatus?: AdvisoryGapStatus;
}

interface CacheEntry {
  ids: string[];
  fetchedAt: string;
  complete: boolean;
}

type AdvisoryCache = Map<string, CacheEntry>;

function unionIds(first: string[], second: string[]): string[] {
  return [...new Set([...first, ...second])].slice(0, MAX_DEPENDENCY_ADVISORY_IDS);
}

const keyOf = (p: PackageRef): string => `${p.name}@${p.version}`;

function decodeCacheEntry(value: unknown, now: number, legacy: boolean): CacheEntry | undefined {
  if (!scannerRecord(value) || !Array.isArray(value.ids) || typeof value.fetchedAt !== "string")
    return undefined;
  const timestamp = Date.parse(value.fetchedAt);
  if (!Number.isFinite(timestamp) || timestamp > now) return undefined;
  if (legacy) {
    const ids = unionIds(
      value.ids.slice(0, MAX_DEPENDENCY_ADVISORY_IDS).filter(isDependencyAdvisoryId),
      [],
    );
    return ids.length > 0 ? { ids, fetchedAt: value.fetchedAt, complete: false } : undefined;
  }
  if (
    typeof value.complete !== "boolean" ||
    value.ids.length > MAX_DEPENDENCY_ADVISORY_IDS ||
    !value.ids.every(isDependencyAdvisoryId)
  )
    return undefined;
  const ids = unionIds(value.ids, []);
  if (!value.complete && ids.length === 0) return undefined;
  return { ids, fetchedAt: value.fetchedAt, complete: value.complete };
}

/** V1 can retain historical findings. Its completeness claims predate response validation. */
function readCache(raw: string | null, now: number): AdvisoryCache {
  const cache: AdvisoryCache = new Map();
  if (raw === null) return cache;
  const parsed = parseJsonObject(Buffer.from(raw), MAX_BYTES);
  if ("issues" in parsed) return cache;
  const doc = parsed.value;
  if ((doc.v !== 1 && doc.v !== 2) || !scannerRecord(doc.entries)) return cache;
  for (const [key, value] of Object.entries(doc.entries).slice(0, MAX_CACHE_ENTRIES)) {
    const entry = decodeCacheEntry(value, now, doc.v === 1);
    if (entry) cache.set(key, entry);
  }
  return cache;
}

const fresh = (e: CacheEntry, now: number): boolean => {
  const age = now - Date.parse(e.fetchedAt);
  return e.complete && age >= 0 && age < TTL_MS;
};

function offlineEvidence(
  missing: PackageRef[],
  cache: AdvisoryCache,
  found: Map<string, string[]>,
  completed: number,
): AdvisoryResult {
  let hasPriorEvidence = false;
  for (const pkg of missing) {
    const name = keyOf(pkg);
    const cached = cache.get(name);
    if (!cached) continue;
    hasPriorEvidence = true;
    if (cached.ids.length > 0) found.set(name, cached.ids);
  }
  const evidenceStatus =
    completed > 0 || found.size > 0 ? "partial" : hasPriorEvidence ? "stale" : "missing";
  return {
    found,
    checked: false,
    evidenceStatus,
    note: `air gap: ${missing.length} package(s) have no current complete advisory answer, and nothing is fetched`,
  };
}

function encodeCache(cache: AdvisoryCache): string {
  const nowFirst = [...cache].sort(
    ([, a], [, b]) => Date.parse(b.fetchedAt) - Date.parse(a.fetchedAt),
  );
  const entries: string[] = [];
  let bytes = Buffer.byteLength('{"v":2,"entries":{}}');
  for (const [key, value] of nowFirst.slice(0, MAX_CACHE_ENTRIES)) {
    const entry = JSON.stringify(key) + ":" + JSON.stringify(value);
    const extra = Buffer.byteLength(entry) + (entries.length > 0 ? 1 : 0);
    if (bytes + extra > MAX_BYTES) break;
    entries.push(entry);
    bytes += extra;
  }
  return '{"v":2,"entries":{' + entries.join(",") + "}}";
}

function retainObservation(
  answer: BatchAdvisoryObservation,
  cached: CacheEntry | undefined,
  fetchedAt: string,
): { ids: string[]; update?: CacheEntry } {
  if (answer.complete)
    return { ids: answer.ids, update: { ids: answer.ids, complete: true, fetchedAt } };
  const ids = unionIds(answer.ids, cached?.ids ?? []);
  if (answer.ids.length === 0) return { ids };
  return { ids, update: { ids, complete: false, fetchedAt } };
}

function collectCacheMisses(
  packages: PackageRef[],
  cache: AdvisoryCache,
  found: Map<string, string[]>,
  now: number,
): PackageRef[] {
  const missing: PackageRef[] = [];
  for (const pkg of packages) {
    const key = keyOf(pkg);
    const hit = cache.get(key);
    if (!hit || !fresh(hit, now)) missing.push(pkg);
    else if (hit.ids.length > 0) found.set(key, hit.ids);
  }
  return missing;
}

function incompleteOnlineEvidence(
  found: Map<string, string[]>,
  total: number,
  completed: number,
  firstGap: BatchAdvisoryObservation["gap"],
): AdvisoryResult {
  return {
    found,
    checked: false,
    evidenceStatus:
      completed > 0 || found.size > 0 ? "partial" : (firstGap?.status ?? "unavailable"),
    note: `OSV lookup incomplete for ${total - completed} package(s): ${firstGap?.reason ?? "missing result"}`,
  };
}

/** Advisories for the given packages: fresh cache, else OSV, else the stale cache with a note. */
export async function loadAdvisories(
  packages: PackageRef[],
  deps: AdvisoryDeps,
): Promise<AdvisoryResult> {
  const unique = [...new Map(packages.map((p) => [keyOf(p), p])).values()];
  const now = deps.now();
  const cache = readCache(deps.readCache(), now);
  const found = new Map<string, string[]>();
  const missing = collectCacheMisses(unique, cache, found, now);
  if (missing.length === 0) return { found, checked: true };
  let completed = unique.length - missing.length;
  if (deps.offline) return offlineEvidence(missing, cache, found, completed);

  const fetchedAt = new Date(now).toISOString();
  const updated = new Set<string>();
  let firstGap: BatchAdvisoryObservation["gap"];
  for (let i = 0; i < missing.length; i += BATCH) {
    const batch = missing.slice(i, i + BATCH);
    const answers = await queryDependencyAdvisoryBatch(batch, deps.post);
    for (const [index, answer] of answers.entries()) {
      const key = keyOf(batch[index]);
      const { ids, update } = retainObservation(answer, cache.get(key), fetchedAt);
      if (ids.length) found.set(key, ids);
      if (answer.complete) completed++;
      else firstGap ??= answer.gap;
      if (update) {
        cache.set(key, update);
        updated.add(key);
      }
    }
  }
  if (updated.size > 0) await writeCacheIfPossible(cache, updated, deps);
  if (completed === unique.length) return { found, checked: true };
  return incompleteOnlineEvidence(found, unique.length, completed, firstGap);
}

async function writeCacheIfPossible(
  cache: AdvisoryCache,
  updated: ReadonlySet<string>,
  deps: AdvisoryDeps,
): Promise<void> {
  try {
    await deps.writeCache(encodeCache(cache), updated);
  } catch {
    // A cache that cannot be written only costs a request next run.
  }
}

export interface DirectAdvisories {
  name: string;
  dev: boolean;
  /** Distinct advisory ids in the dependency and everything it brings. */
  ids: string[];
}

type PackageAdvisories = PackageRef & { ids: readonly string[] };

/** For each direct dependency, the advisories in its closure (itself included). Clean ones are left out. */
export function advisoriesPerDirect(
  graph: DepGraph,
  found: ReadonlyMap<string, string[]>,
): DirectAdvisories[] {
  return advisoryInventory(graph, found).direct;
}

export function advisoryInventory(graph: DepGraph, found: ReadonlyMap<string, string[]>) {
  const direct: DirectAdvisories[] = [];
  const matched = new Map<string, PackageAdvisories>();
  for (const [name, start] of graph.direct) {
    const seen = new Set<string>();
    const stack = [start];
    const ids = new Set<string>();
    while (stack.length > 0) {
      const id = stack.pop() as string;
      if (seen.has(id)) continue;
      seen.add(id);
      const node = graph.nodes.get(id);
      if (!node) continue;
      const key = keyOf(node);
      const known = found.get(key);
      if (known?.length) {
        const { name, version } = node;
        matched.set(key, { name, version, ids: known });
        for (const advisory of known) ids.add(advisory);
      }
      stack.push(...node.deps);
    }
    if (ids.size > 0) {
      direct.push({ name, dev: graph.nodes.get(start)?.dev ?? false, ids: [...ids] });
    }
  }
  direct.sort((a, b) => b.ids.length - a.ids.length || a.name.localeCompare(b.name));
  return { direct, packages: [...matched.values()] };
}

function readCacheFile(path: string): string | null {
  try {
    const bytes = readRegularFileBytesIfPresent(path, MAX_BYTES);
    return bytes === null ? null : new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function reconcileEntry(original: CacheEntry | undefined, incoming: CacheEntry): CacheEntry {
  if (!original) return incoming;
  const difference = Date.parse(incoming.fetchedAt) - Date.parse(original.fetchedAt);
  if (!Number.isFinite(difference)) throw new Error("Invalid advisory cache timestamp");
  if (difference < 0) {
    if (original.complete) return original;
    return { ...original, ids: unionIds(original.ids, incoming.ids) };
  }
  if (difference > 0 && incoming.complete) return incoming;
  if (
    difference === 0 &&
    incoming.complete &&
    original.complete &&
    incoming.ids.length === original.ids.length &&
    incoming.ids.every((id) => original.ids.includes(id))
  )
    return incoming;
  return {
    complete: false,
    fetchedAt: incoming.fetchedAt,
    ids: unionIds(incoming.ids, original.ids),
  };
}

function replaceCacheFile(path: string, cache: AdvisoryCache): void {
  const temporary = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temporary, "wx", 0o600);
  let published = false;
  try {
    try {
      writeFileSync(fd, encodeCache(cache));
    } finally {
      closeSync(fd);
    }
    renameSync(temporary, path);
    published = true;
  } finally {
    if (!published) unlinkSync(temporary);
  }
}

async function writeCacheFile(
  path: string,
  raw: string,
  updated?: ReadonlySet<string>,
): Promise<void> {
  if (isReadOnlyMode()) return;
  const absolute = resolve(path);
  mkdirSync(dirname(absolute), { recursive: true });
  const canonical = join(realpathSync(dirname(absolute)), basename(absolute));
  await withSqliteMutex(canonical + ".lock.sqlite", async () => {
    const now = Date.now();
    const current = readCache(readCacheFile(canonical), now);
    for (const [key, entry] of readCache(raw, now)) {
      if (!updated || updated.has(key)) current.set(key, reconcileEntry(current.get(key), entry));
    }
    replaceCacheFile(canonical, current);
  });
}

function defaultPost(): AdvisoryDeps["post"] {
  const deadline = AbortSignal.timeout(60_000);
  let remaining = MAX_BYTES;
  return async (url, body) => {
    if (remaining <= 0) throw new Error("OSV response byte limit exceeded");
    const response = await fetch(url, {
      method: "POST",
      body,
      signal: AbortSignal.any([deadline, AbortSignal.timeout(20_000)]),
      redirect: "error",
      credentials: "omit",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "user-agent": "sandstream-kit",
      },
    });
    if (response.status !== 200 || response.redirected) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`HTTP ${response.status}`);
    }
    const bytes = await readCappedBody(response, remaining);
    if (bytes === null) {
      remaining = 0;
      throw new Error("OSV response byte limit exceeded");
    }
    remaining -= bytes.length;
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      // Invalid text is a malformed response, like an empty or invalid JSON body.
      return "";
    }
  };
}

/** The real I/O: bounded OSV requests and a cache file under ~/.kit. */
export function defaultAdvisoryDeps(offline: boolean): AdvisoryDeps {
  const path = process.env.KIT_ADVISORY_CACHE ?? join(homedir(), ".kit", "osv-advisories.json");
  return {
    offline,
    now: () => Date.now(),
    post: defaultPost(),
    readCache: () => readCacheFile(path),
    writeCache: (raw, updated) => writeCacheFile(path, raw, updated),
  };
}
