/**
 * Fail on NEW dependency debt, not on the debt you already have.
 *
 * A repo with 30 known advisories cannot adopt a gate that fails on all 30 — it gets disabled the
 * same afternoon. What it can adopt is a gate that freezes today's debt in a file and fails the
 * moment something NEW appears. The design that makes this work, rather than rot:
 *
 *   - **The repo's own package manager does the auditing.** npm, pnpm, yarn or bun, whichever the
 *     lockfile says. Completeness is assessed against that manager's report contract.
 *   - **The known list is data, not code** (`.kit/advisories.json`), so a dependency bump produces a
 *     small readable diff instead of a code change.
 *   - **The file may only shrink.** An entry that no longer applies is an ERROR, not a shrug:
 *     without that rule the list silently accumulates dead ids, and a gate whose baseline nobody
 *     prunes stops meaning anything. Fixing a vulnerability and pruning the line belong in the same
 *     commit.
 *   - **Remaining debt is summarised per severity** on every run, so the size is visible without
 *     opening the file.
 *
 * Package managers validate different sources and emit different evidence. Parse their runtime
 * outcomes before deciding whether it is safe to compare with or update a baseline.
 */

import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { access } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { npmAuditArgs, npmAuditGap, readNpmAuditReport } from "./npm-audit-report.js";
import {
  npmAuditLockfile,
  npmScopeGap,
  readNpmAuditScope,
  type NpmAuditScope,
} from "./npm-audit-scope.js";
import { scannerRecord, type ScannerEvidenceStatus } from "./check-scanner-evidence.js";
import { managerAuditRunner, runManagerAudit } from "./manager-audit-run.js";
import { isAdditionalManager } from "./manager-audit-scope.js";
import { validatedFindingLabel } from "./reported-source-evidence.js";
import { withSqliteMutex } from "./sqlite-mutex.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import { parseJsonObject } from "./utils/json-object.js";
import { sameIdentity } from "./utils/same-file.js";

export const ADVISORY_BASELINE_FILE = ".kit/advisories.json";

export type Severity = "critical" | "high" | "moderate" | "low" | "info";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "moderate", "low", "info"];

export interface Advisory {
  /** GHSA identifier — the one id every ecosystem agrees on. */
  id: string;
  package: string;
  severity: Severity;
  title: string;
}

export interface Baseline {
  advisories: Record<string, Omit<Advisory, "id">>;
}

export interface AuditRunner {
  manager: string;
  command: string[];
  proofCommand?: string[];
  versionCommand?: string[];
}

/** Which package manager's audit to run, decided by the lockfile that is actually committed. */
export async function detectAuditRunner(root: string): Promise<AuditRunner | null> {
  const has = async (file: string): Promise<boolean> => {
    try {
      await access(join(root, file));
      return true;
    } catch {
      return false;
    }
  };
  if (await has("bun.lockb")) return managerAuditRunner("bun");
  if (await has("bun.lock")) return managerAuditRunner("bun");
  if (await has("pnpm-lock.yaml")) return managerAuditRunner("pnpm");
  if (await has("yarn.lock")) return managerAuditRunner("yarn");
  if (npmAuditLockfile(root)) return { manager: "npm", command: ["npm", ...npmAuditArgs("info")] };
  return null;
}

function normaliseSeverity(value: unknown): Severity | null {
  const s = String(value ?? "").toLowerCase();
  if (s === "medium") return "moderate";
  return (SEVERITY_ORDER as string[]).includes(s) ? (s as Severity) : null;
}

/**
 * Keys that are structure, not package names.
 *
 * bun reports `{"@babel/core": [ …advisories… ]}` — the package name is the OBJECT KEY and appears
 * in no field, so the walk has to read keys. npm reports `{"vulnerabilities": {"pkg": {…}}}`, where
 * reading keys blindly would invent a package called "vulnerabilities". Measured against both.
 */
const STRUCTURAL_KEYS = new Set([
  "vulnerabilities",
  "advisories",
  "metadata",
  "data",
  "actions",
  "muted",
  "findings",
  "via",
  "effects",
  "results",
  "dependencies",
  "devDependencies",
  "ignored",
  "children",
  "value",
  "objects",
]);

/** npm package name shape, scoped or plain. */
const PACKAGE_NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;

const GHSA = /GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}/i;

/**
 * Extract identifiers from an already validated report. The count alone does not establish
 * completeness. Each subprocess also needs its own report and coverage checks.
 */
export function parseAuditJson(text: string): Advisory[] {
  const found = new Map<string, Advisory>();

  const visit = (node: unknown, inheritedPackage?: string, inheritedSeverity?: Severity): void => {
    if (Array.isArray(node)) {
      for (const child of node) visit(child, inheritedPackage, inheritedSeverity);
      return;
    }
    if (typeof node !== "object" || node === null) return;
    const obj = node as Record<string, unknown>;

    const pkg =
      (typeof obj.module_name === "string" && obj.module_name) ||
      (typeof obj.name === "string" && obj.name) ||
      (typeof obj.package === "string" && obj.package) ||
      inheritedPackage;
    const severity = normaliseSeverity(obj.severity) ?? inheritedSeverity;

    const idSource = [obj.github_advisory_id, obj.ghsa_id, obj.url, obj.id, obj.source, obj.cve]
      .map((v) => (typeof v === "string" ? v : ""))
      .find((v) => GHSA.test(v));
    const id = idSource ? (GHSA.exec(idSource)?.[0].toUpperCase() ?? null) : null;

    if (id && pkg && severity) {
      const title =
        (typeof obj.title === "string" && obj.title) ||
        (typeof obj.overview === "string" && obj.overview.slice(0, 120)) ||
        "";
      // Keep the first sighting: the outermost node carries the package the repo depends on,
      // while deeper `via` chains name transitive hops.
      if (!found.has(id)) found.set(id, { id, package: pkg, severity, title });
    }

    for (const [key, value] of Object.entries(obj)) {
      // A key that looks like a package name IS the package name for everything under it — that is
      // bun's whole shape. Structural keys are excluded so npm's wrapper objects do not become
      // packages.
      const keyAsPackage =
        !STRUCTURAL_KEYS.has(key) &&
        PACKAGE_NAME.test(key) &&
        typeof value === "object" &&
        value !== null
          ? key
          : undefined;
      visit(value, keyAsPackage ?? pkg, severity);
    }
  };

  // Some managers emit one JSON document per line (yarn berry). Try the whole text first, then
  // fall back to line-by-line so a single malformed line cannot blind the rest.
  try {
    visit(JSON.parse(text));
  } catch {
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed.startsWith("{")) continue;
      try {
        visit(JSON.parse(trimmed));
      } catch {
        /* not this line */
      }
    }
  }

  return [...found.values()].sort((a, b) => a.id.localeCompare(b.id));
}

export interface BaselineDiff {
  /** In the audit, not in the baseline: what the gate fails on. */
  added: Advisory[];
  /** In the baseline, no longer in the audit: the file must shrink, so this is also an error. */
  stale: Array<{ id: string } & Omit<Advisory, "id">>;
  /** Everything still present and known, counted per severity. */
  remaining: Record<Severity, number>;
}

export function diffAgainstBaseline(current: Advisory[], baseline: Baseline): BaselineDiff {
  const known = baseline.advisories ?? {};
  const currentIds = new Set(current.map((a) => a.id));

  const remaining: Record<Severity, number> = {
    critical: 0,
    high: 0,
    moderate: 0,
    low: 0,
    info: 0,
  };
  const added: Advisory[] = [];
  for (const advisory of current) {
    if (known[advisory.id]) remaining[advisory.severity] += 1;
    else added.push(advisory);
  }

  const stale = Object.entries(known)
    .filter(([id]) => !currentIds.has(id))
    .map(([id, entry]) => ({ id, ...entry }));

  return { added, stale, remaining };
}

/** The highest severity in a set, for the check's own severity field. */
export function worstSeverity(advisories: Advisory[]): Severity | null {
  for (const s of SEVERITY_ORDER) if (advisories.some((a) => a.severity === s)) return s;
  return null;
}

/** A one-line summary of remaining debt, so the size is visible without opening the file. */
export function describeRemaining(remaining: Record<Severity, number>): string {
  const parts = SEVERITY_ORDER.filter((s) => remaining[s] > 0).map((s) => `${remaining[s]} ${s}`);
  return parts.length > 0 ? parts.join(", ") : "none";
}

const MAX_BASELINE_BYTES = 8 * 1024 * 1024;
const BASELINE_LOCK = ".advisories.lock.sqlite";

type BaselineLocation = {
  path: string;
  root: BigIntStats;
  directory: BigIntStats | undefined;
};

type ReadableBaseline = { location: BaselineLocation } & (
  | { status: "missing" }
  | { status: "complete"; baseline: Baseline; bytes: Buffer; file: BigIntStats }
);

type BaselineRead = ReadableBaseline | { status: "malformed" | "unavailable"; reason: string };

function parseBaseline(bytes: Buffer): Baseline | undefined {
  const parsed = parseJsonObject(bytes, MAX_BASELINE_BYTES);
  if ("issues" in parsed || !scannerRecord(parsed.value.advisories)) return undefined;
  const advisories: Baseline["advisories"] = Object.create(null);
  for (const [id, entry] of Object.entries(parsed.value.advisories)) {
    const key = id.toUpperCase();
    if (GHSA.exec(id)?.[0] !== id || Object.hasOwn(advisories, key) || !scannerRecord(entry))
      return undefined;
    const pkg = validatedFindingLabel(entry.package);
    const severity = typeof entry.severity === "string" ? normaliseSeverity(entry.severity) : null;
    if (!pkg || !severity || typeof entry.title !== "string") return undefined;
    advisories[key] = { package: pkg, severity, title: entry.title };
  }
  return { advisories };
}

function observedBaselineLocation(root: string): BaselineLocation {
  const canonical = realpathSync(root);
  const project = lstatSync(canonical, { bigint: true });
  const path = join(canonical, ADVISORY_BASELINE_FILE);
  const directory = lstatSync(dirname(path), { bigint: true, throwIfNoEntry: false });
  if (
    !project.isDirectory() ||
    !sameIdentity(project, project) ||
    (directory && (!directory.isDirectory() || !sameIdentity(directory, directory)))
  ) {
    throw new Error("Could not verify the advisory baseline directory.");
  }
  return { path, root: project, directory };
}

function sameBaselineProject(a: BaselineLocation, b: BaselineLocation): boolean {
  return relative(a.path, b.path) === "" && sameIdentity(a.root, b.root);
}

function sameBaselineLocation(a: BaselineLocation, b: BaselineLocation): boolean {
  return (
    sameBaselineProject(a, b) &&
    (a.directory === undefined ? b.directory === undefined : sameIdentity(a.directory, b.directory))
  );
}

function sameBaselineFile(a: BigIntStats, b: BigIntStats): boolean {
  return (
    sameIdentity(a, b) &&
    b.isFile() &&
    b.nlink === 1n &&
    a.mode === b.mode &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs
  );
}

function readBaselineBytes(path: string, expected: BigIntStats): Buffer {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const fd = openSync(path, flags);
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (!sameBaselineFile(expected, opened) || opened.size > BigInt(MAX_BASELINE_BYTES))
      throw new Error("Could not verify the advisory baseline file.");
    const bytes = Buffer.alloc(Number(opened.size) + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (count === 0) break;
      offset += count;
    }
    if (
      offset !== Number(opened.size) ||
      !sameBaselineFile(opened, fstatSync(fd, { bigint: true })) ||
      !sameBaselineFile(opened, lstatSync(path, { bigint: true }))
    ) {
      throw new Error("The advisory baseline changed during the read.");
    }
    return bytes.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

type BaselineObservation = { location: BaselineLocation } & (
  { file: undefined; bytes: undefined } | { file: BigIntStats; bytes: Buffer }
);

function observeBaseline(root: string): BaselineObservation {
  const location = observedBaselineLocation(root);
  const file = lstatSync(location.path, { bigint: true, throwIfNoEntry: false });
  if (file && !file.isFile()) throw new Error("The advisory baseline is not a regular file.");
  const bytes = file ? readBaselineBytes(location.path, file) : undefined;
  if (!sameBaselineLocation(location, observedBaselineLocation(root)))
    throw new Error("The advisory baseline directory changed during the read.");
  return file && bytes
    ? { location, file, bytes }
    : { location, file: undefined, bytes: undefined };
}

export function readBaseline(root: string): BaselineRead {
  try {
    const { location, file, bytes } = observeBaseline(root);
    if (!file) return { status: "missing", location };
    const baseline = parseBaseline(bytes);
    return baseline
      ? { status: "complete", baseline, bytes, file, location }
      : { status: "malformed", reason: `${ADVISORY_BASELINE_FILE} is malformed` };
  } catch {
    return {
      status: "unavailable",
      reason: `${ADVISORY_BASELINE_FILE} could not be read as a bounded regular file`,
    };
  }
}

export function baselineIsCurrent(root: string, expected: ReadableBaseline): boolean {
  try {
    const { location, file, bytes } = observeBaseline(root);
    if (!sameBaselineLocation(expected.location, location)) return false;
    if (expected.status === "missing") return file === undefined;
    return (
      file !== undefined && sameBaselineFile(expected.file, file) && expected.bytes.equals(bytes)
    );
  } catch {
    return false;
  }
}

/**
 * Serialise the baseline with sorted ids and no timestamp.
 *
 * No `generatedAt`: a timestamp turns every accept into a diff even when the data is identical,
 * and this file exists to make dependency changes readable in review.
 */
export function renderBaseline(advisories: Advisory[]): string {
  const sorted = [...advisories].sort((a, b) => a.id.localeCompare(b.id));
  const body: Baseline["advisories"] = {};
  for (const a of sorted) body[a.id] = { package: a.package, severity: a.severity, title: a.title };
  return `${JSON.stringify({ advisories: body }, null, 2)}\n`;
}

function publicationSnapshot(
  root: string,
  expected: ReadableBaseline,
): ReadableBaseline | undefined {
  if (!baselineIsCurrent(root, expected)) return undefined;
  if (expected.location.directory) return expected;
  try {
    mkdirSync(dirname(expected.location.path), { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return undefined;
    throw error;
  }
  const created = readBaseline(root);
  return created.status === "missing" &&
    created.location.directory &&
    sameBaselineProject(expected.location, created.location)
    ? created
    : undefined;
}

function installBaseline(temporary: string, snapshot: ReadableBaseline): boolean {
  const { path } = snapshot.location;
  if (snapshot.status === "complete") {
    renameSync(temporary, path);
    return true;
  }
  try {
    // Hard-link the completed file only if the destination name is still unoccupied.
    linkSync(temporary, path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw error;
  }
}

function stagedBaselineMatches(path: string, expected: BigIntStats, content: Buffer): boolean {
  try {
    return readBaselineBytes(path, expected).equals(content);
  } catch {
    return false;
  }
}

function publishBaseline(
  root: string,
  content: Buffer,
  snapshot: ReadableBaseline,
  scopeIsCurrent: (() => boolean) | undefined,
): boolean {
  if (!baselineIsCurrent(root, snapshot)) return false;
  const staging = mkdtempSync(join(dirname(snapshot.location.path), ".advisories-"));
  const stage = lstatSync(staging, { bigint: true });
  try {
    const temporary = join(staging, "content");
    writeFileSync(temporary, content, { flag: "wx", mode: 0o600 });
    if (snapshot.status === "complete" && process.platform !== "win32") {
      chmodSync(temporary, Number(snapshot.file.mode & 0o777n));
    }
    const stagedFile = lstatSync(temporary, { bigint: true });
    if (scopeIsCurrent && !scopeIsCurrent()) return false;
    if (
      !sameIdentity(stage, lstatSync(staging, { bigint: true, throwIfNoEntry: false })) ||
      !stagedBaselineMatches(temporary, stagedFile, content) ||
      !baselineIsCurrent(root, snapshot)
    ) {
      return false;
    }
    // The lock serializes Kit updates. A direct filesystem writer does not honor it.
    return installBaseline(temporary, snapshot);
  } finally {
    if (sameIdentity(stage, lstatSync(staging, { bigint: true, throwIfNoEntry: false }))) {
      rmSync(staging, { recursive: true, force: true, maxRetries: 3 });
    }
  }
}

export async function writeBaseline(
  root: string,
  advisories: Advisory[],
  expected: ReadableBaseline,
  scopeIsCurrent?: () => boolean,
): Promise<boolean> {
  const content = Buffer.from(renderBaseline(advisories));
  const rendered = parseBaseline(content);
  if (!rendered || Object.keys(rendered.advisories).length !== advisories.length) return false;
  const snapshot = publicationSnapshot(root, expected);
  if (!snapshot) return false;
  if (snapshot.status === "missing")
    return publishBaseline(root, content, snapshot, scopeIsCurrent);
  const lock = join(dirname(snapshot.location.path), BASELINE_LOCK);
  return withSqliteMutex(lock, async () =>
    publishBaseline(root, content, snapshot, scopeIsCurrent),
  );
}

export interface AuditOutcome {
  advisories: Advisory[];
  /** Set when the audit could not produce a readable result — never treated as "clean". */
  error?: string;
  evidenceStatus?: ScannerEvidenceStatus;
  lockfile?: string;
  scopeIsCurrent?: () => boolean;
  manager: string;
}

function npmExecution(result: SpawnSyncReturns<string>): ExecResult {
  const { error, status, stdout, stderr } = result;
  const code = error && "code" in error ? error.code : undefined;
  return {
    stdout: stdout ?? "",
    stderr: stderr ?? "",
    exitCode: status ?? 1,
    ok: status === 0 && !error,
    noNumericExitStatus: status === null ? true : undefined,
    didNotStart: code === "ENOENT" || code === "EACCES" ? true : undefined,
    truncated: code === "ENOBUFS",
    timedOut: code === "ETIMEDOUT",
  };
}

function npmOutcome(
  result: SpawnSyncReturns<string>,
  root: string,
  scope: NpmAuditScope,
): AuditOutcome {
  const execution = npmExecution(result);
  const report = readNpmAuditReport(execution.stdout);
  const scopeGap = npmScopeGap(root, scope, report.inventory);
  const gap = npmAuditGap(report, execution, "info") ?? scopeGap;
  const advisories = parseAuditJson(JSON.stringify({ vulnerabilities: report.vulnerabilities }));
  const missingId = Object.values(report.vulnerabilities).some(({ via }) =>
    via.some((entry) => typeof entry !== "string" && !GHSA.test(entry.url)),
  );
  const reason =
    gap?.reason ??
    (missingId ? "npm audit contains an advisory without a baseline GHSA identifier" : undefined);
  return {
    advisories,
    error: reason,
    evidenceStatus:
      gap?.status ?? (missingId ? "partial" : report.count ? "complete" : "complete-empty"),
    manager: "npm",
    ...(scopeGap ? {} : { lockfile: scope.file }),
    ...(reason
      ? {}
      : { scopeIsCurrent: () => npmScopeGap(root, scope, scope.inventory) === undefined }),
  };
}

/** Run the selected manager and validate the evidence before returning a baseline verdict. */
export function runAudit(
  root: string,
  runner: AuditRunner,
  timeoutMs = 180_000,
  env: NodeJS.ProcessEnv = process.env,
): AuditOutcome {
  const { manager } = runner;
  if (isAdditionalManager(manager)) return runManagerAudit(root, runner, manager, timeoutMs, env);
  if (manager !== "npm") {
    return {
      manager,
      advisories: [],
      evidenceStatus: "unsupported",
      error: "unsupported audit manager",
    };
  }

  const scope = readNpmAuditScope(root);
  if ("status" in scope) {
    return { advisories: [], error: scope.reason, evidenceStatus: scope.status, manager };
  }
  const [bin, ...args] = runner.command;
  const r = spawnSync(bin, args, {
    cwd: root,
    encoding: "utf-8",
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...env, NO_COLOR: "1" },
  });
  return npmOutcome(r, root, scope);
}
