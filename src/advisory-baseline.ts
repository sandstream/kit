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

import { lstatSync, renameSync } from "node:fs";
import { writeFile, mkdir, access, mkdtemp, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { npmAuditArgs, npmAuditGap, readNpmAuditReport } from "./npm-audit-report.js";
import {
  npmAuditLockfile,
  npmScopeGap,
  readNpmAuditScope,
  type NpmAuditScope,
} from "./npm-audit-scope.js";
import {
  scannerObject,
  scannerRecord,
  type ScannerEvidenceStatus,
} from "./check-scanner-evidence.js";
import { managerAuditRunner, runManagerAudit } from "./manager-audit-run.js";
import { isAdditionalManager } from "./manager-audit-scope.js";
import { validatedFindingLabel } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { writeFileExclusive } from "./utils/exclusive-file.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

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

type ReadableBaseline =
  { status: "missing" } | { status: "complete"; baseline: Baseline; bytes: Buffer };

type BaselineRead = ReadableBaseline | { status: "malformed" | "unavailable"; reason: string };

function parseBaseline(bytes: Buffer): Baseline | undefined {
  const parsed = scannerObject(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (!scannerRecord(parsed?.advisories)) return undefined;
  const advisories: Baseline["advisories"] = Object.create(null);
  for (const [id, entry] of Object.entries(parsed.advisories)) {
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

export function readBaseline(root: string): BaselineRead {
  const path = join(root, ADVISORY_BASELINE_FILE);
  const unavailable = {
    status: "unavailable",
    reason: `${ADVISORY_BASELINE_FILE} could not be read as a bounded regular file`,
  } as const;
  let bytes: Buffer | null;
  try {
    const directory = lstatSync(dirname(path), { throwIfNoEntry: false });
    if (directory && !directory.isDirectory()) return unavailable;
    bytes = readRegularFileBytesIfPresent(path);
  } catch {
    return unavailable;
  }
  if (!bytes) return { status: "missing" };
  const malformed = {
    status: "malformed",
    reason: `${ADVISORY_BASELINE_FILE} is malformed`,
  } as const;
  try {
    const baseline = parseBaseline(bytes);
    return baseline ? { status: "complete", baseline, bytes } : malformed;
  } catch {
    return malformed;
  }
}

export function baselineIsCurrent(root: string, expected: ReadableBaseline): boolean {
  const current = readBaseline(root);
  return expected.status === "missing"
    ? current.status === "missing"
    : current.status === "complete" && expected.bytes.equals(current.bytes);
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

export async function writeBaseline(
  root: string,
  advisories: Advisory[],
  expected: ReadableBaseline,
): Promise<boolean> {
  const path = join(root, ADVISORY_BASELINE_FILE);
  const dir = dirname(path);
  const content = renderBaseline(advisories);
  if (!baselineIsCurrent(root, expected)) return false;
  if (expected.status === "missing") {
    await mkdir(dir, { recursive: true });
    if (!baselineIsCurrent(root, expected)) return false;
    try {
      await writeFileExclusive(path, content);
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw error;
    }
  }
  const staging = await mkdtemp(join(dir, ".advisories-"));
  try {
    const temporary = join(staging, "content");
    await writeFile(temporary, content, { encoding: "utf8", flag: "wx" });
    if (!baselineIsCurrent(root, expected)) return false;
    renameSync(temporary, path);
    return true;
  } finally {
    await rm(staging, { recursive: true, force: true, maxRetries: 3 });
  }
}

export interface AuditOutcome {
  advisories: Advisory[];
  /** Set when the audit could not produce a readable result — never treated as "clean". */
  error?: string;
  evidenceStatus?: ScannerEvidenceStatus;
  lockfile?: string;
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
