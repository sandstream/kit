/**
 * OSV's list of malicious editor extensions, fetched whole and compared on this machine.
 *
 * OSV can also be asked per name, but its names are case sensitive (`CodeInKlingon.git-worktree-menu`)
 * and an editor may store the lower-case form, so a per-name question misses records. The whole list
 * is small (21 records, 22 kB on 2026-12-26), and taking it all means that no extension name leaves
 * the machine.
 *
 * The list is cached for 24 hours under `~/.kit`. In an air gap nothing is fetched. An old list is
 * used only when a new one cannot be read, and says its date.
 */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { compareTriple, triple } from "./osv-first-fixed.js";
import { readCappedBody } from "./utils/readCappedBody.js";
import { readZipEntries } from "./zip-entries.js";

const EXTENSION_LIST_URL = "https://osv-vulnerabilities.storage.googleapis.com/VSCode/all.zip";
const TTL_MS = 24 * 3_600_000;
const MAX_ZIP_BYTES = 8 * 1024 * 1024;
const LIMITS = { maxEntries: 20_000, maxEntryBytes: 1024 * 1024 };
const ID = /^MAL-\d{4}-\d{1,9}$/;
/** `publisher.name`, as both registries spell it. */
export const EXTENSION_ID = /^[a-z0-9][\w-]{0,127}\.[a-z0-9][\w.-]{0,127}$/i;

/** Where an extension is published. The same id can be clean in one and hijacked in the other. */
export type ExtensionRegistry = "marketplace" | "open-vsx";

export interface ExtensionRecord {
  id: string;
  /** Lower case: extension ids are compared without case, as the editors do. */
  extension: string;
  registry: ExtensionRegistry;
  /** The versions named as malicious. Empty means every version. */
  versions: string[];
  /** The first release after the malicious ones, when the record names one. */
  fixed?: string;
}

export interface ExtensionList {
  records: ExtensionRecord[];
  fetchedAt: string;
}

export interface ExtensionListDeps {
  /** GET the zip, or throw. */
  fetchZip: (url: string) => Promise<Buffer>;
  now: () => number;
  readCache: () => string | null;
  writeCache: (raw: string) => void;
  /** Air gap: no request at all. */
  offline: boolean;
}

interface RawAffected {
  package?: { ecosystem?: unknown; name?: unknown };
  versions?: unknown;
  ranges?: unknown;
}

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];

function registryOf(ecosystem: unknown): ExtensionRegistry | null {
  if (ecosystem === "VSCode") return "marketplace";
  return ecosystem === "VSCode:https://open-vsx.org" ? "open-vsx" : null;
}

function fixedIn(ranges: unknown): string | undefined {
  const events = (Array.isArray(ranges) ? ranges : []).flatMap(
    (r) => (r as { events?: { fixed?: unknown }[] } | null)?.events ?? [],
  );
  const fixed = events.map((e) => e?.fixed).filter((v): v is string => typeof v === "string");
  return fixed.length === 1 && triple(fixed[0]) ? fixed[0] : undefined;
}

/** The extensions one OSV record names. Throws on a malicious record this check cannot read. */
function recordsIn(text: string): ExtensionRecord[] {
  const doc = JSON.parse(text) as { id?: unknown; withdrawn?: unknown; affected?: unknown };
  const { id } = doc;
  if (typeof id !== "string" || !id.startsWith("MAL-") || doc.withdrawn) return [];
  const affected = Array.isArray(doc.affected) ? (doc.affected as RawAffected[]) : [];
  const out = affected.flatMap((a) => {
    const registry = registryOf(a?.package?.ecosystem);
    const name = a?.package?.name;
    if (!registry || typeof name !== "string" || !EXTENSION_ID.test(name)) return [];
    const fixed = fixedIn(a.ranges);
    return [
      {
        id,
        extension: name.toLowerCase(),
        registry,
        versions: strings(a.versions),
        ...(fixed && { fixed }),
      },
    ];
  });
  if (!ID.test(id) || out.length === 0) throw new Error("OSV lists a record kit cannot read");
  return out;
}

/** Every malicious extension in OSV's zip. An empty list is an error, not good news. Pure. */
export function parseExtensionList(zip: Buffer): ExtensionRecord[] {
  const records = readZipEntries(zip, LIMITS)
    .filter((e) => e.name.endsWith(".json"))
    .flatMap((e) => recordsIn(e.text));
  if (records.length === 0) throw new Error("OSV's list of extensions was empty");
  return records;
}

function cachedRecord(value: unknown): ExtensionRecord | null {
  const r = value as Partial<ExtensionRecord> | null;
  if (typeof r?.id !== "string" || !ID.test(r.id)) return null;
  if (typeof r.extension !== "string" || !EXTENSION_ID.test(r.extension)) return null;
  if (r.registry !== "marketplace" && r.registry !== "open-vsx") return null;
  // `versions` decides between "these versions" and "every version": never guess it.
  if (!Array.isArray(r.versions) || strings(r.versions).length !== r.versions.length) return null;
  const { id, extension, registry, versions } = r;
  const fixed = typeof r.fixed === "string" && triple(r.fixed) ? { fixed: r.fixed } : {};
  return { id, extension, registry, versions, ...fixed };
}

/** The saved list, or null when any part of it does not read: the file is only as good as the disk. */
function readCached(raw: string | null, now: number): ExtensionList | null {
  if (raw === null) return null;
  try {
    const doc = JSON.parse(raw) as Partial<ExtensionList> & { v?: unknown };
    const at = typeof doc.fetchedAt === "string" ? Date.parse(doc.fetchedAt) : NaN;
    if (doc.v !== 1 || !(at <= now) || !Array.isArray(doc.records) || !doc.records.length)
      return null;
    const records = doc.records.map(cachedRecord);
    if (records.includes(null)) return null;
    return {
      records: records as ExtensionRecord[],
      fetchedAt: new Date(at).toISOString(),
    };
  } catch {
    return null;
  }
}

function reason(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return msg.replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 160);
}

/** The list, and why it is not a fresh one (`gap`). `list` is null when nothing could be read. */
export async function loadExtensionList(
  deps: ExtensionListDeps,
): Promise<{ list: ExtensionList | null; gap?: string }> {
  const now = deps.now();
  const cached = readCached(deps.readCache(), now);
  if (cached && now - Date.parse(cached.fetchedAt) < TTL_MS) return { list: cached };
  if (deps.offline) return { list: cached, gap: "air gap: nothing is fetched" };
  try {
    const records = parseExtensionList(await deps.fetchZip(EXTENSION_LIST_URL));
    const list = { records, fetchedAt: new Date(now).toISOString() };
    try {
      deps.writeCache(JSON.stringify({ v: 1, ...list }));
    } catch {
      // A cache that cannot be written only costs a request next run.
    }
    return { list };
  } catch (e) {
    return { list: cached, gap: `OSV's list could not be read: ${reason(e)}` };
  }
}

/**
 * What `record` says about `version`: named as malicious, before the release that ends the malicious
 * ones ("range"), or nothing. A record that lists versions and no fixed release says nothing about
 * the others: those are mostly real extensions whose publisher was hijacked for a few releases.
 */
export function recordHit(record: ExtensionRecord, version: string): "listed" | "range" | null {
  if (record.versions.length === 0 || record.versions.includes(version)) return "listed";
  const fixed = record.fixed ? triple(record.fixed) : null;
  const installed = triple(version);
  return fixed && installed && compareTriple(installed, fixed) < 0 ? "range" : null;
}

/** The real I/O: `fetch` with a timeout and a size cap, and the cache file under ~/.kit. */
export function defaultExtensionListDeps(offline: boolean): ExtensionListDeps {
  const path = join(homedir(), ".kit", "osv-editor-extensions.json");
  return {
    offline,
    now: () => Date.now(),
    fetchZip: async (url) => {
      const res = await fetch(url, {
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
        headers: { "user-agent": "sandstream-kit" },
      });
      if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
      const body = await readCappedBody(res, MAX_ZIP_BYTES);
      if (!body) throw new Error("response larger than 8 MiB");
      return body;
    },
    readCache: () => {
      try {
        return readFileSync(path, "utf8");
      } catch {
        return null;
      }
    },
    writeCache: (raw) => {
      mkdirSync(dirname(path), { recursive: true });
      const tmp = `${path}.${process.pid}.tmp`;
      writeFileSync(tmp, raw, { mode: 0o600 });
      renameSync(tmp, path);
    },
  };
}
