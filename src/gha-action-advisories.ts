/**
 * Known advisories for the GitHub Actions a workflow uses, from OSV's "GitHub Actions" ecosystem
 * (GitHub-reviewed GHSA records: tj-actions/changed-files, reviewdog, codeql-action and the rest).
 *
 * Which version a step runs:
 *   - a release tag (`@v4.1.2`) as written;
 *   - a commit SHA with a version comment (`@<sha> # v4.1.2`), the commented version;
 *   - a commit SHA without one: not checked. OSV's commit queries match GIT ranges, and the GHSA
 *     records for this ecosystem carry ECOSYSTEM ranges only (measured: a commit query for
 *     tj-actions/changed-files returns nothing). kit does not guess the version;
 *   - a moving tag or branch (`@v4`, `@main`): not checked, and not reported again here, because
 *     `kit gha-audit` already reports it as an unpinned action.
 *
 * OSV matches no version in this ecosystem (src/gha-action-ranges.ts), so kit asks which records
 * exist per action name in one `querybatch`, fetches the full records only for the names that have
 * any (`/v1/query`), and reads the ranges itself. Answers are kept for the run only.
 *
 * Only action names leave the machine (`owner/repo`, and `owner/repo/path` for an action in a
 * sub-folder), through the same POST kit's dependency advisories use
 * (src/dependency-surface-advisories.ts). Like the dependency lookup it is off unless asked for
 * (`KIT_ADVISORIES=1` or `[scan] advisories = true`): the names of an organisation's private
 * actions would otherwise leave the machine without anyone choosing that. In an air gap, or with
 * `KIT_ADVISORIES=0`, nothing is sent. A lookup that cannot finish is a "could not check" row; it never reads as clean.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { actionUses } from "./gha-audit.js";
import { workflowFindingSource } from "./gha-finding-evidence.js";
import { at } from "./gha-lines.js";
import { actionVersionHit, type ActionVuln } from "./gha-action-ranges.js";

const ECOSYSTEM = "GitHub Actions";
const OSV = "https://api.osv.dev/v1";
const MAX_NAMES = 1000;
const NAME = "action advisories";
const VULNERABLE_RULE = {
  id: "CWE-1395",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1395.html",
  title: "Dependency on Vulnerable Third-Party Component",
};

type Severity = NonNullable<SecurityCheckResult["severity"]>;

export interface ActionAdvisoryDeps {
  /** POST a JSON body and return the response body, or throw. */
  post: (url: string, body: string) => Promise<string>;
  /** CISA KEV and ENISA EU KEV: which of these CVEs are listed, or a note saying why that is unknown. */
  kev: (cves: string[]) => Promise<{ listed: Set<string>; note?: string }>;
  /** Air gap: no request at all. */
  offline: boolean;
}

interface Workflow {
  file: string;
  text: string;
}

interface Use {
  file: string;
  line: number;
  action: string;
  ref: string;
}

interface Versioned extends Use {
  version: string;
}

interface Sorted {
  versioned: Versioned[];
  noVersion: Use[];
  moving: number;
}

const SHA = /^[0-9a-f]{40}$/i;
const RELEASE = /^v?\d+\.\d+\.\d+$/;

/** The `# v1.2.3` comment after a SHA pin on its line, or null. */
function commentVersion(lineText: string): string | null {
  const m = /#\s*(v?\d+\.\d+\.\d+)(?![\d.])/.exec(lineText);
  return m ? m[1] : null;
}

/** The version a ref runs: a release tag, a SHA pin's comment (null if none), else undefined. */
function versionOf(ref: string, lineText: string): string | null | undefined {
  if (SHA.test(ref)) return commentVersion(lineText);
  return RELEASE.test(ref) ? ref : undefined;
}

/** Each step's action and the version it runs, or why that is not known. Pure. */
export function sortActionUses(workflows: Workflow[]): Sorted {
  const out: Sorted = { versioned: [], noVersion: [], moving: 0 };
  for (const { file, text } of workflows) {
    const lines = text.split(/\r?\n/);
    for (const u of actionUses(text).filter((use) => !use.local)) {
      const use = { file, line: u.line, action: u.action, ref: u.ref };
      const version = versionOf(u.ref, lines[u.line - 1] ?? "");
      if (version === undefined) out.moving++;
      else if (version === null) out.noVersion.push(use);
      else out.versioned.push({ ...use, version });
    }
  }
  return out;
}

/** The OSV names an action can be filed under: as written, its `owner/repo`, both lower case. */
function namesOf(action: string): string[] {
  const repo = action.split("/").slice(0, 2).join("/");
  return [...new Set([action, repo, action.toLowerCase(), repo.toLowerCase()])];
}

function reason(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return msg.replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 160);
}

/** Which names OSV holds any record for: one `querybatch`. */
async function namesWithRecords(names: string[], deps: ActionAdvisoryDeps): Promise<string[]> {
  const body = JSON.stringify({
    queries: names.map((name) => ({ package: { name, ecosystem: ECOSYSTEM } })),
  });
  const doc = JSON.parse(await deps.post(`${OSV}/querybatch`, body)) as { results?: unknown };
  if (!Array.isArray(doc?.results) || doc.results.length !== names.length) {
    throw new Error("OSV answered in a shape this check does not read");
  }
  return names.filter((_, i) => {
    const vulns = (doc.results as { vulns?: unknown }[])[i]?.vulns;
    return Array.isArray(vulns) && vulns.length > 0;
  });
}

/** The full records for one name. A paged answer is refused: part of a list is not the list. */
async function recordsFor(name: string, deps: ActionAdvisoryDeps): Promise<ActionVuln[]> {
  const body = JSON.stringify({ package: { name, ecosystem: ECOSYSTEM } });
  const doc = JSON.parse(await deps.post(`${OSV}/query`, body)) as {
    vulns?: unknown;
    next_page_token?: unknown;
  };
  if (doc?.next_page_token) throw new Error(`OSV paged the records for ${name}`);
  if (doc?.vulns !== undefined && !Array.isArray(doc.vulns)) {
    throw new Error("OSV answered in a shape this check does not read");
  }
  return (doc?.vulns as ActionVuln[] | undefined) ?? [];
}

/** Every record OSV holds for these actions, by id. */
async function lookup(actions: string[], deps: ActionAdvisoryDeps): Promise<ActionVuln[]> {
  const names = [...new Set(actions.flatMap(namesOf))];
  if (names.length > MAX_NAMES) throw new Error(`more than ${MAX_NAMES} action names`);
  const byId = new Map<string, ActionVuln>();
  for (const name of await namesWithRecords(names, deps)) {
    for (const v of await recordsFor(name, deps)) {
      if (typeof v?.id === "string") byId.set(v.id, v);
    }
  }
  return [...byId.values()];
}

interface Match {
  use: Versioned;
  vuln: ActionVuln;
  fixed: string | null;
}

function matches(versioned: Versioned[], vulns: ActionVuln[]): Match[] {
  const out: Match[] = [];
  for (const use of versioned) {
    const names = new Set(namesOf(use.action).map((n) => n.toLowerCase()));
    for (const vuln of vulns) {
      const hit = actionVersionHit(vuln, names, use.version);
      if (hit.affected) out.push({ use, vuln, fixed: hit.fixed });
    }
  }
  return out;
}

const SEVERITY: Record<string, Severity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MODERATE: "medium",
  LOW: "low",
};

function cvesOf(vuln: ActionVuln): string[] {
  const aliases = Array.isArray(vuln.aliases) ? vuln.aliases : [];
  return aliases.filter((a): a is string => typeof a === "string" && /^CVE-\d{4}-\d{4,}$/.test(a));
}

function severityOf(vuln: ActionVuln, kev: Set<string>): { severity: Severity; kev: boolean } {
  const label = vuln.database_specific?.severity;
  const given = (typeof label === "string" && SEVERITY[label]) || "medium";
  const listed = cvesOf(vuln).some((c) => kev.has(c));
  const severity = listed && (given === "medium" || given === "low") ? "high" : given;
  return { severity, kev: listed };
}

const clean = (text: unknown, max: number): string =>
  typeof text === "string" ? text.replace(/[\x00-\x1f\x7f]/g, " ").slice(0, max) : "";

function findingRow(m: Match, kev: Set<string>, kevNote?: string): SecurityCheckResult {
  const { use, vuln, fixed } = m;
  const id = clean(vuln.id, 64);
  const { severity, kev: listed } = severityOf(vuln, kev);
  const aliases = cvesOf(vuln);
  const marks = [
    aliases.length ? aliases.join(", ") : "",
    listed ? "CISA KEV or ENISA EU KEV: exploited in the wild" : "",
    kevNote ? `known-exploited lists not checked: ${clean(kevNote, 120)}` : "",
  ].filter(Boolean);
  const summary = clean(vuln.summary, 160);
  return {
    category: "supply-chain",
    name: `vulnerable action ${use.action}@${use.version} ${id} (${use.file})`,
    status: severity === "high" || severity === "critical" ? "fail" : "warn",
    severity,
    detail: `${at(use.file, use.line)}: ${use.action} ${use.version} is affected by ${id}${marks.length ? ` (${marks.join("; ")})` : ""}${summary ? `: ${summary}` : ""}; first fixed version: ${fixed ?? "none listed"}; https://osv.dev/vulnerability/${id}`,
    suggestion: fixed
      ? `move to ${use.action} ${fixed} or later, pinned to its full commit SHA with the version in a comment`
      : `no fixed version is listed: replace ${use.action} or drop the step`,
    rule: VULNERABLE_RULE,
    findingSources: [workflowFindingSource(use.file, "gha-action-advisory", severity, [use.line])],
  };
}

function notCheckedRow(sorted: Sorted): SecurityCheckResult | null {
  const { noVersion, moving } = sorted;
  if (noVersion.length === 0 && moving === 0) return null;
  const shown = noVersion.slice(0, 5).map((u) => `${at(u.file, u.line)} ${u.action}`);
  const more = noVersion.length > 5 ? ` (+${noVersion.length - 5} more)` : "";
  const parts = [
    noVersion.length
      ? `${noVersion.length} SHA pin(s) with no version comment, so no version to look up: ${shown.join(", ")}${more}`
      : "",
    moving ? `${moving} moving tag or branch ref(s), reported above as unpinned` : "",
  ].filter(Boolean);
  return {
    category: "supply-chain",
    name: `${NAME}: not checked`,
    status: "skip",
    detail: `not checked against OSV: ${parts.join("; ")}`,
    ...(noVersion.length && {
      suggestion: "add the release after the SHA, `uses: owner/repo@<sha> # v1.2.3`",
    }),
  };
}

function couldNotCheck(why: string, count: number): SecurityCheckResult {
  return {
    category: "supply-chain",
    name: `${NAME}: could not check`,
    status: "warn",
    severity: "medium",
    detail: `${count} action version(s) not checked against OSV GitHub Actions advisories: ${why}`,
    suggestion: "run `kit gha-audit` again with network access to api.osv.dev",
  };
}

async function kevFor(found: Match[], deps: ActionAdvisoryDeps) {
  const cves = [...new Set(found.flatMap((m) => cvesOf(m.vuln)))];
  if (cves.length === 0) return { listed: new Set<string>() };
  try {
    return await deps.kev(cves);
  } catch (e) {
    return { listed: new Set<string>(), note: reason(e) };
  }
}

/** The advisory rows for these workflows. */
export async function auditActionAdvisories(
  workflows: Workflow[],
  deps: ActionAdvisoryDeps,
): Promise<SecurityCheckResult[]> {
  const sorted = sortActionUses(workflows);
  const rows: SecurityCheckResult[] = [];
  const { versioned } = sorted;
  if (versioned.length > 0) rows.push(...(await versionedRows(versioned, deps)));
  const skipped = notCheckedRow(sorted);
  if (skipped) rows.push(skipped);
  return rows;
}

async function versionedRows(
  versioned: Versioned[],
  deps: ActionAdvisoryDeps,
): Promise<SecurityCheckResult[]> {
  if (deps.offline) return [couldNotCheck("air gap: nothing is fetched", versioned.length)];
  let vulns: ActionVuln[];
  try {
    vulns = await lookup([...new Set(versioned.map((u) => u.action))], deps);
  } catch (e) {
    return [couldNotCheck(`OSV lookup failed: ${reason(e)}`, versioned.length)];
  }
  const found = matches(versioned, vulns);
  if (found.length === 0) {
    return [
      {
        category: "supply-chain",
        name: NAME,
        status: "pass",
        detail: `${versioned.length} action version(s) checked against OSV GitHub Actions advisories: none known`,
      },
    ];
  }
  const kev = await kevFor(found, deps);
  return found.map((m) => findingRow(m, kev.listed, kev.note));
}

function readWorkflows(cwd: string): Workflow[] {
  const dir = resolve(cwd, ".github", "workflows");
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
  } catch {
    return [];
  }
  const out: Workflow[] = [];
  for (const file of files) {
    try {
      out.push({ file, text: readFileSync(join(dir, file), "utf8") });
    } catch {
      // runGhaAudit reports an unreadable workflow; it is not audited here either.
    }
  }
  return out;
}

/**
 * The project's air gap: `KIT_AIRGAP` or `[air_gap]` in `.kit.toml`. No `.kit.toml` leaves the
 * environment to decide; one that cannot be read counts as an air gap, as for dependency advisories.
 */
async function isOffline(cwd: string, env: NodeJS.ProcessEnv): Promise<boolean> {
  const { resolveAirGap } = await import("./airgap/config.js");
  const path = join(cwd, ".kit.toml");
  if (!existsSync(path)) return resolveAirGap(undefined, env).enabled;
  try {
    const { loadConfig } = await import("./config.js");
    return resolveAirGap((await loadConfig(path)).air_gap, env).enabled;
  } catch {
    return true;
  }
}

/** Asked for, as the dependency lookup is: `KIT_ADVISORIES=1` or `[scan] advisories = true`; `=0` wins. */
async function advisoriesAsked(cwd: string, env: NodeJS.ProcessEnv): Promise<boolean> {
  if (env.KIT_ADVISORIES === "0") return false;
  if (env.KIT_ADVISORIES === "1") return true;
  const path = join(cwd, ".kit.toml");
  if (!existsSync(path)) return false;
  try {
    const { loadConfig } = await import("./config.js");
    return (await loadConfig(path)).scan?.advisories === true;
  } catch {
    return false;
  }
}

/** The real I/O: kit's OSV POST, its CISA KEV reader, and the project's air-gap setting. */
async function defaultDeps(cwd: string, env: NodeJS.ProcessEnv): Promise<ActionAdvisoryDeps> {
  const offline = await isOffline(cwd, env);
  const { defaultAdvisoryDeps } = await import("./dependency-surface-advisories.js");
  return {
    offline,
    post: defaultAdvisoryDeps(offline).post,
    kev: async (cves) => {
      const { defaultIntelDeps, loadExploitIntel } = await import("./exploit-intel.js");
      const intel = await loadExploitIntel(cves, defaultIntelDeps(offline));
      return {
        listed: new Set(intel.kev.keys()),
        ...(!(intel.kevChecked && intel.euKevChecked) && {
          note: intel.notes.join("; ") || "feed not read",
        }),
      };
    },
  };
}

/**
 * `kit gha-audit`: advisories for the actions in `.github/workflows/*`. `env` and `deps` are
 * the process's and the real I/O unless a caller (a test) passes its own.
 */
export async function runActionAdvisories(
  cwd: string,
  { deps, env = process.env }: { deps?: ActionAdvisoryDeps; env?: NodeJS.ProcessEnv } = {},
): Promise<SecurityCheckResult[]> {
  const workflows = readWorkflows(cwd);
  if (workflows.length === 0) return [];
  if (!(await advisoriesAsked(cwd, env))) {
    return [
      {
        category: "supply-chain",
        name: `${NAME}: not checked`,
        status: "skip",
        detail:
          env.KIT_ADVISORIES === "0"
            ? "KIT_ADVISORIES=0: action versions are not looked up in OSV"
            : "off by default: set KIT_ADVISORIES=1 or [scan] advisories = true to look up action versions in OSV (it sends owner/repo names, private ones included)",
      },
    ];
  }
  return auditActionAdvisories(workflows, deps ?? (await defaultDeps(cwd, env)));
}
