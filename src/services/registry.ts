/**
 * `kit services` registry: a per-user index of the local services agents start.
 *
 * WHY. Agent sessions (Claude Code, Codex) start containers, Supabase stacks and dev servers and
 * then end without stopping them. Weeks later nobody can tell who owns a container or whether it is
 * still needed. The registry records who started what, for which project, and until when (the
 * lease). An entry whose lease has ended is safe for anyone to stop.
 *
 * STORAGE. One JSON file under the per-user kit state dir (`~/.kit/services.json`, override with
 * `KIT_SERVICES_FILE`). Every write takes an exclusive lock, re-reads, applies the change and
 * publishes it with temp file + rename, so two agents that register at the same moment cannot
 * drop each other's entry. Readers never take the lock: a rename is atomic, so a reader sees the
 * old file or the new file, never half of one.
 *
 * LOCK. The lock is the SQLite OS lock the audit log uses (`withSqliteMutex` on
 * `services.json.lock.sqlite`). Only the holder's own exit or close releases it, and the OS
 * releases it when the holder dies. Nothing judges it by age: an earlier `wx` lock file was broken
 * after 30 s, so a holder that paused (laptop sleep, a debugger) lost its lock to a waiter while
 * still writing, and its release then deleted the waiter's lock (kit-research
 * `implicit-state-machines-tla-dst-vs-kit`, E1). No age rule is safe while the holder lives.
 */

import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { withSqliteMutex } from "../sqlite-mutex.js";

export const SERVICE_KINDS = ["supabase", "compose", "container", "pid", "port"] as const;
export type ServiceKind = (typeof SERVICE_KINDS)[number];

export type AgentKind = "claude" | "codex" | "unknown";

export interface ServiceOwner {
  agent: AgentKind;
  /** Harness session id when the environment exposes one. */
  session?: string;
  /** Free-form name from `--owner` (a person, or an agent without a session id). */
  label?: string;
}

export interface StopRequest {
  by: ServiceOwner;
  at: string;
  message?: string;
}

export interface ServiceEntry {
  name: string;
  kind: ServiceKind;
  ref: string;
  project: string;
  owner: ServiceOwner;
  purpose?: string;
  startedAt: string;
  leaseUntil: string;
  stopRequest?: StopRequest;
  /** Set by the SessionEnd hook when the owning session ended; cleared when it resumes. */
  ownerEndedAt?: string;
}

export interface ServiceRegistry {
  version: 1;
  services: ServiceEntry[];
}

export function servicesFile(env: NodeJS.ProcessEnv = process.env): string {
  const override = env.KIT_SERVICES_FILE;
  if (override && override.length > 0) return override;
  return join(homedir(), ".kit", "services.json");
}

function emptyRegistry(): ServiceRegistry {
  return { version: 1, services: [] };
}

function isEntry(value: unknown): value is ServiceEntry {
  if (!value || typeof value !== "object") return false;
  const e = value as Record<string, unknown>;
  return (
    typeof e.name === "string" &&
    typeof e.kind === "string" &&
    (SERVICE_KINDS as readonly string[]).includes(e.kind) &&
    typeof e.ref === "string" &&
    typeof e.project === "string" &&
    typeof e.startedAt === "string" &&
    typeof e.leaseUntil === "string" &&
    !!e.owner &&
    typeof e.owner === "object"
  );
}

/**
 * Read the registry. A missing file is an empty registry. A corrupt file throws: silently
 * treating it as empty would let the next write erase every entry.
 */
export function readRegistry(path: string = servicesFile()): ServiceRegistry {
  if (!existsSync(path)) return emptyRegistry();
  const raw = readFileSync(path, "utf8");
  if (raw.trim() === "") return emptyRegistry();
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`services registry is not valid JSON: ${path}`);
  }
  const services = (parsed as { services?: unknown }).services;
  if (!Array.isArray(services)) throw new Error(`services registry has no services array: ${path}`);
  return { version: 1, services: services.filter(isEntry) };
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** The lock file sits next to the registry, at its canonical path (the mutex needs one). */
function lockPathFor(path: string): string {
  return join(realpathSync(dirname(path)), `${basename(path)}.lock.sqlite`);
}

/** Publish the file with temp file + rename. Windows can refuse a rename while a reader has the
 *  target open, so retry briefly on the codes it uses for that. */
function writeAtomic(path: string, content: string): void {
  const tmp = join(dirname(path), `.services.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
  for (let attempt = 0; ; attempt++) {
    try {
      renameSync(tmp, path);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (attempt >= 20 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) {
        rmSync(tmp, { force: true });
        throw err;
      }
      sleepSync(25);
    }
  }
}

/**
 * Apply `change` to the registry under the lock and write the result. `change` mutates the
 * registry in place and returns a value for the caller. When it returns with `write: false`
 * nothing is written (a no-op hook must not churn the file).
 */
export async function mutateRegistry<T>(
  change: (registry: ServiceRegistry) => { result: T; write?: boolean },
  path: string = servicesFile(),
): Promise<T> {
  mkdirSync(dirname(path), { recursive: true });
  return withSqliteMutex(
    lockPathFor(path),
    async () => {
      const registry = readRegistry(path);
      const { result, write = true } = change(registry);
      if (write) writeAtomic(path, `${JSON.stringify(registry, null, 2)}\n`);
      return result;
    },
    "services registry",
  );
}

export function findEntry(registry: ServiceRegistry, name: string): ServiceEntry | undefined {
  return registry.services.find((e) => e.name === name);
}

export function leaseActive(entry: ServiceEntry, now: number = Date.now()): boolean {
  const until = Date.parse(entry.leaseUntil);
  return Number.isFinite(until) && until > now;
}

const DEFAULT_TTL_MS = 4 * 60 * 60 * 1000;
const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const DEFAULT_TTL = "4h";

/** Parse `30m`, `4h`, `2d` into milliseconds. Returns null for anything else. */
export function parseTtl(text: string | undefined): number | null {
  if (text === undefined) return DEFAULT_TTL_MS;
  const m = /^(\d+)(m|h|d)$/.exec(text.trim());
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2] === "m" ? 60_000 : m[2] === "h" ? 3_600_000 : 86_400_000;
  const ms = n * unit;
  if (ms <= 0 || ms > MAX_TTL_MS) return null;
  return ms;
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const DOCKER_REF_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

export function validName(name: string): boolean {
  return NAME_RE.test(name);
}

/**
 * Refs end up as arguments to docker / supabase / taskkill. They are passed as argv, never
 * through a shell, except the Windows `supabase` shim; validating them here keeps that one shell
 * call safe and catches typos early.
 */
export function validateRef(kind: ServiceKind, ref: string): string | null {
  if (kind === "pid") {
    return /^[1-9]\d{0,9}$/.test(ref) ? null : "pid ref must be a positive integer";
  }
  if (kind === "port") {
    const n = Number(ref);
    return /^\d{1,5}$/.test(ref) && Number.isFinite(n) && n >= 1 && n <= 65535
      ? null
      : "port ref must be 1-65535";
  }
  return DOCKER_REF_RE.test(ref)
    ? null
    : `${kind} ref may contain only letters, digits, '.', '_' and '-'`;
}
