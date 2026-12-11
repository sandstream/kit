/**
 * `kit check` rows for CLIs on this machine that are behind their installer's newest version.
 *
 * `kit tools list --latest` measured this, but only when someone ran it: infisical sat two minor
 * versions behind (0.43.96, newest 0.45.19) and `kit check` said nothing, because the gate reads
 * currency for declared `latest` pins only and never fills the cache (#500, requirement 6: the
 * check stays fast and offline-safe).
 *
 * So the lookup runs beside the check instead of inside it:
 *
 *   - `kit tools list --latest` writes the tools that are behind to `~/.kit/tool-currency.json`.
 *   - `kit check` reads that file. A tool listed as behind is measured again (`--version`, one
 *     run per listed tool, none for the others), so an update made since the lookup clears the
 *     row at once.
 *   - When the file is missing or older than its TTL (24h, `KIT_TOOL_LATEST_TTL_H`), `kit check`
 *     starts `kit tools list --latest` detached and does not wait for it. The next check reads
 *     the answer. Air-gap posture starts nothing and reads nothing, and neither does
 *     `KIT_TOOL_CURRENCY=off` (the test runner sets it) or CI.
 *
 * A row is a warning, not a failure: the tool works, it is old. The suggestion follows the
 * dependency rule: the newest release at least 14 days old, or at once the first release that
 * fixes a known vulnerability.
 */
import { spawn } from "node:child_process";
import {
  closeSync,
  fstatSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { SecurityCheckResult } from "./security-types.js";
import { compareVersions } from "./tool-latest.js";
import { isReadOnlyMode } from "./read-only-mode.js";

/** One tool that was behind when the lookup ran. */
export interface CurrencyEntry {
  name: string;
  installed: string;
  latest: string;
  path: string;
  source: string;
}

export interface CurrencyReport {
  /** When the lookup ran (ms since epoch). */
  at: number;
  /** How many tools the lookup compared, behind or not. */
  checked: number;
  behind: CurrencyEntry[];
}

/** The fields of a `kit tools list` fact this module reads. */
export interface CurrencyFact {
  name: string;
  path: string | null;
  provenance: { source: string } | null;
  currency?: { drift: string; installed?: string; latest?: string };
}

const DEFAULT_TTL_HOURS = 24;
/** A refresh started less than this long ago is still running, or failed: do not start another. */
const REFRESH_GUARD_MS = 15 * 60_000;

export function ttlMs(env: Record<string, string | undefined> = process.env): number {
  const hours = Number.parseFloat(env.KIT_TOOL_LATEST_TTL_H ?? "");
  return (hours > 0 ? hours : DEFAULT_TTL_HOURS) * 3_600_000;
}

export function reportPath(
  home: string = homedir(),
  env: Record<string, string | undefined> = process.env,
): string {
  return join(env.KIT_AUDIT_ANCHOR_DIR ?? join(home, ".kit"), "tool-currency.json");
}

/** The report a `kit tools list --latest` run leaves: only the tools that are behind. */
export function reportFromFacts(facts: CurrencyFact[], at: number): CurrencyReport {
  const behind: CurrencyEntry[] = [];
  let checked = 0;
  for (const f of facts) {
    if (!f.path || !f.currency) continue;
    checked++;
    const c = f.currency;
    if (c.drift !== "behind" || !c.installed || !c.latest) continue;
    behind.push({
      name: f.name,
      installed: c.installed,
      latest: c.latest,
      path: f.path,
      source: f.provenance?.source ?? "unknown",
    });
  }
  return { at, checked, behind };
}

export function writeCurrencyReport(report: CurrencyReport, path: string = reportPath()): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(report, null, 2) + "\n", { mode: 0o600 });
  } catch {
    /* a report kit cannot write is a check that says "not looked up", not a failed list */
  }
}

/** The report on disk, or null when it is missing or not one kit wrote. */
export function readCurrencyReport(path: string = reportPath()): CurrencyReport | null {
  try {
    const raw = JSON.parse(readFileSync(path, "utf-8")) as Partial<CurrencyReport>;
    if (typeof raw.at !== "number" || !Array.isArray(raw.behind)) return null;
    const behind = raw.behind.filter(
      (e): e is CurrencyEntry =>
        typeof e?.name === "string" &&
        typeof e.installed === "string" &&
        typeof e.latest === "string" &&
        typeof e.path === "string" &&
        typeof e.source === "string",
    );
    return { at: raw.at, checked: typeof raw.checked === "number" ? raw.checked : 0, behind };
  } catch {
    return null;
  }
}

/** The command that updates a tool with the installer that owns it, when kit can name it. */
function updateCommand(e: CurrencyEntry): string | undefined {
  if (e.source === "mise") return `mise use -g ${e.name}@<version>`;
  if (e.source === "brew") return `brew upgrade ${e.name}`;
  if (e.source === "npm-global") return `npm install -g ${e.name}@<version>`;
  return undefined;
}

export interface CurrencyDeps {
  now: () => number;
  ttlMs: number;
  offline: boolean;
  read: () => CurrencyReport | null;
  /** The version the binary at `path` reports now, or null when it no longer runs. */
  versionOf: (path: string) => Promise<string | null>;
  /** Start a lookup in the background. Must not wait for it. */
  refresh: () => void;
}

const row = (
  name: string,
  status: SecurityCheckResult["status"],
  detail: string,
  extra: Partial<SecurityCheckResult> = {},
): SecurityCheckResult => ({ category: "supply-chain", name, status, detail, ...extra });

/** The rows, and a background lookup when the report is missing or stale. */
export async function checkToolCurrency(
  deps: CurrencyDeps,
  declared: ReadonlySet<string> = new Set(),
): Promise<SecurityCheckResult[]> {
  if (deps.offline) return [row("tool currency", "skip", "air-gap posture: not looked up")];
  const report = deps.read();
  const stale = report === null || deps.now() - report.at > deps.ttlMs;
  if (stale) deps.refresh();
  if (report === null) {
    return [
      row(
        "tool currency",
        "skip",
        "not looked up yet: `kit tools list --latest` started in the background; the next check reads it",
      ),
    ];
  }
  const when = new Date(report.at).toISOString().slice(0, 10);
  const out: SecurityCheckResult[] = [];
  for (const e of report.behind) {
    // `[tools]` pins are the tools gate's question, and a scanner bump follows the upstream watch.
    if (declared.has(e.name)) continue;
    const now = await deps.versionOf(e.path);
    if (now === null) continue; // removed or moved since the lookup
    const cmp = compareVersions(now, e.latest);
    if (cmp === null || cmp >= 0) continue; // updated since the lookup
    const cmd = updateCommand(e);
    out.push(
      row(
        `tool currency: ${e.name}`,
        "warn",
        `${e.name} ${now} is behind ${e.latest} (installed by ${e.source}, looked up ${when})`,
        {
          severity: "low",
          suggestion:
            "Update to the newest release at least 14 days old, or at once to the first release that fixes a known vulnerability" +
            (cmd ? `: ${cmd}` : ""),
        },
      ),
    );
  }
  if (out.length > 0) return out;
  const age = stale ? ", older than its TTL: a new lookup started" : "";
  return [row("tool currency", "pass", `${report.checked} tool(s) current as of ${when}${age}`)];
}

/** The real lookup: `kit tools list --latest --json`, detached, at most once per guard window. */
function startBackgroundRefresh(path: string = reportPath()): void {
  // The guard file and the report the lookup writes are writes; read-only mode makes neither.
  if (process.env.CI || isReadOnlyMode()) return;
  const guard = `${path}.refresh`;
  try {
    mkdirSync(dirname(guard), { recursive: true });
    // One handle for the check and the write, so the guard read is the guard written.
    const fd = openSync(guard, "a+", 0o600);
    try {
      const st = fstatSync(fd);
      if (st.size > 0 && Date.now() - st.mtimeMs < REFRESH_GUARD_MS) return;
      ftruncateSync(fd, 0);
      writeSync(fd, String(Date.now()));
    } finally {
      closeSync(fd);
    }
    const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
    const child = spawn(process.execPath, [cli, "tools", "list", "--latest", "--json"], {
      detached: process.platform !== "win32",
      stdio: "ignore",
      windowsHide: true,
    });
    child.on("error", () => {});
    child.unref();
  } catch {
    /* a lookup kit cannot start leaves the "not looked up" row; the check itself goes on */
  }
}

/** `--version` of the binary at `path`, read as `kit tools list` reads it. */
async function realVersionOf(path: string): Promise<string | null> {
  const { execFileNoThrow } = await import("./utils/execFileNoThrow.js");
  const r = await execFileNoThrow(path, ["--version"], { timeout: 10_000 });
  if (!r.ok) return null;
  const m = (r.stdout || r.stderr || "").match(/(\d+[\d.]*)/);
  return m ? m[1] : null;
}

/** The rows for `kit check` on this machine. `KIT_TOOL_CURRENCY=off` turns them off. */
export async function checkToolCurrencyHere(
  declared: Iterable<string>,
  offline: boolean,
): Promise<SecurityCheckResult[]> {
  if (process.env.KIT_TOOL_CURRENCY === "off") return [];
  const path = reportPath();
  return checkToolCurrency(
    {
      now: () => Date.now(),
      ttlMs: ttlMs(),
      offline,
      read: () => readCurrencyReport(path),
      versionOf: realVersionOf,
      refresh: () => startBackgroundRefresh(path),
    },
    new Set(declared),
  );
}
