/**
 * Anonymous database access, read statically from SQL migrations.
 *
 * A policy such as `FOR SELECT USING (true)` lets anyone with the public anon key read every row
 * of a table. The migration reads like ordinary public-content setup, so the exposure is easy to
 * miss, above all when the table also holds a phone number or an email address.
 *
 * Static first: this reads `CREATE POLICY`, `GRANT` and `REVOKE` statements in file name order and
 * lists each table that anonymous readers can select from. A live check against a database needs a
 * read-only role and is deferred. Out of scope here: roles other than anon and public, and policies
 * created outside the SQL files in the repository.
 *
 * On a Supabase project, a new table in `public` starts with every privilege granted to `anon` and
 * `authenticated` through default privileges, so a `public` table without row level security is
 * readable with the publishable key ("A table in an exposed schema without RLS is readable and
 * writable by any role with a grant on it",
 * https://supabase.com/docs/guides/database/postgres/row-level-security). There, a table created in
 * `public` counts as granted to anon unless a `REVOKE … FROM anon` on it, on all tables in `public`,
 * or an `ALTER DEFAULT PRIVILEGES … REVOKE … FROM anon` before it takes the grant away. Other
 * schemas are not exposed by default and are skipped. `FORCE ROW LEVEL SECURITY` alone does not
 * enable it.
 *
 * A second row, `signed-in database access`, lists each table where a permissive policy
 * `TO authenticated USING (true)` for select or all lets every signed-in user read every row. On
 * Supabase anyone can sign up, so on most apps that is close to public. It warns, and fails only
 * when the table has a personal-looking column, by the same column rule as the anon row. A table
 * anon can already read is left to the anon row if it covers the same personal columns.
 */

import { constants } from "node:fs";
import { access, open, readdir, readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";

import {
  applySelectPrivileges,
  grantDefaultAnonSelect,
  isPublicTable,
  readableColumns,
  rolesOf,
  selectSources,
  type SelectPrivileges,
  type SqlLocation,
} from "./anon-sql-privileges.js";
import { columnsOf, normTable, splitStatements } from "./anon-sql-statements.js";
import { loadPublicTables, type PublicTables } from "./anon-public-tables.js";
import type { SecurityCheckResult } from "./check-security.js";
import {
  describeReadableTable,
  SIGNED_IN_ACCESS_CHECK,
  signedInResult,
} from "./check-signed-in-access.js";
import { sanitizeDisplayText } from "./display-text.js";
import {
  collectSourceEvidence,
  reportedSourcePosition,
  type FindingSource,
  type SourceEvidence,
} from "./reported-source-evidence.js";

const ANON_ACCESS_CHECK = "anonymous database access";

const MAX_SQL_BYTES = 2 * 1024 * 1024;
const MAX_SQL_FILES = 2000;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".worktrees"]);

export interface SqlSource {
  file: string;
  text: string;
}

export interface ReadableTable {
  table: string;
  /** Column names that look personal (phone, email, person name, national id). */
  personalColumns: string[];
  /** The statements that open the table, for the report. */
  via: string[];
}

type AnonReadableTable = ReadableTable & { evidence: SourceEvidence };

export interface AnonAnalysis {
  readable: AnonReadableTable[];
  /** Tables anon cannot read that every signed-in user can, through `TO authenticated USING (true)`. */
  signedIn: ReadableTable[];
  /** Files with an unterminated quote, comment or dollar quote, which may hide statements. */
  incomplete: string[];
}

const PERSONAL_COLUMN =
  /(^|_)(phone|mobile|telephone|tel|email|e_?mail|ssn|personnummer|national_?id|birth_?date|dob)(_|$)|(first|last|full|sur|customer|guest|contact|person)_?name$/;

const ANON_ROLES = new Set(["anon", "public"]);

function isOpenExpression(expr: string): boolean {
  const flat = expr.replace(/[\s()]/g, "").toLowerCase();
  return flat === "true" || flat === "1=1";
}

interface State {
  tables: Map<string, Set<string>>;
  rls: Set<string>;
  disabledRls: Map<string, SqlLocation>;
  policies: Map<string, { table: string; open: boolean; signedIn: boolean; location: SqlLocation }>;
  selectPrivileges: SelectPrivileges;
  /** Supabase only: ALTER DEFAULT PRIVILEGES took select on new public tables away from anon. */
  defaultsRevoked: boolean;
  supabase: boolean;
}

export interface AnonAccessOptions {
  /** Model Supabase's default grants: a public table without row level security is readable by anon. */
  supabase?: boolean;
}

function addColumns(state: State, table: string, cols: string[]): void {
  const set = state.tables.get(table) ?? new Set<string>();
  for (const c of cols) set.add(c);
  state.tables.set(table, set);
}

const POLICY_HEAD_RE = /^create\s+policy\s+(\x22[^\x22]+\x22|\S+)\s+on\s+(\S+)([\s\S]*)$/i;
const POLICY_CMD_RE = /\bfor\s+(all|select|insert|update|delete)\b/i;
const POLICY_TO_RE = /\bto\s+([\w\x22,\s]+?)(?=\s+(using|with\s+check)\b|$)/i;
const POLICY_USING_RE = /\busing\s*\(/i;

/** The text inside the parentheses after USING, found by counting depth, or undefined. */
function usingExpression(rest: string): string | undefined {
  const m = POLICY_USING_RE.exec(rest);
  if (!m) return undefined;
  const start = m.index + m[0].length;
  let depth = 1;
  for (let i = start; i < rest.length; i++) {
    if (rest[i] === "(") depth++;
    if (rest[i] === ")" && --depth === 0) return rest.slice(start, i);
  }
  return undefined;
}

/** The roles a permissive select-or-all policy with USING (true) opens every row to, else none. */
function rolesOpenedToAllRows(rest: string): string[] {
  if (/\bas\s+restrictive\b/i.test(rest)) return [];
  const cmd = (rest.match(POLICY_CMD_RE)?.[1] ?? "all").toLowerCase();
  if (cmd !== "all" && cmd !== "select") return [];
  // Not named `using`: a contextual keyword that some parsers read as a declaration.
  const condition = usingExpression(rest);
  if (condition === undefined || !isOpenExpression(condition)) return [];
  return rolesOf(rest.match(POLICY_TO_RE)?.[1]);
}

function applyPolicy(state: State, stmt: string, location: SqlLocation): void {
  const head = stmt.match(POLICY_HEAD_RE);
  if (!head) return;
  const table = normTable(head[2]);
  const roles = rolesOpenedToAllRows(head[3]);
  state.policies.set(policyKey(table, head[1]), {
    table,
    open: roles.some((r) => ANON_ROLES.has(r)),
    signedIn: roles.includes("authenticated"),
    location,
  });
}

const CREATE_TABLE_RE =
  /^create\s+table\s+(?:if\s+not\s+exists\s+)?(\S+?)\s*\(([\s\S]*)\)\s*[\w\s=(),\x27\x22]*$/i;
const ALTER_TABLE_RE = /^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(\S+)\s+([\s\S]*)$/i;
const DROP_POLICY_RE = /^drop\s+policy\s+(?:if\s+exists\s+)?(\x22[^\x22]+\x22|\S+)\s+on\s+(\S+)/i;

function policyKey(table: string, name: string): string {
  return `${table}\u0000${name.replace(/\x22/g, "")}`;
}

function applyAlter(state: State, table: string, action: string, location: SqlLocation): void {
  if (/^enable\s+row\s+level\s+security\b/i.test(action)) {
    state.rls.add(table);
    state.disabledRls.delete(table);
  }
  if (/^disable\s+row\s+level\s+security\b/i.test(action)) {
    state.rls.delete(table);
    state.disabledRls.set(table, location);
  }
  for (const add of action.matchAll(
    /add\s+column\s+(?:if\s+not\s+exists\s+)?\x22?([A-Za-z_]\w*)\x22?/gi,
  )) {
    addColumns(state, table, [add[1].toLowerCase()]);
  }
}

function createTable(state: State, table: string, cols: string[], location: SqlLocation): void {
  const isNew = !state.tables.has(table);
  addColumns(state, table, cols);
  if (state.supabase && isNew && isPublicTable(table) && !state.defaultsRevoked)
    grantDefaultAnonSelect(state.selectPrivileges, table, location);
}

const DROP_TABLE_RE = /^drop\s+table\s+(?:if\s+exists\s+)?([^;]+?)(?:\s+(?:cascade|restrict))?$/i;

function dropTables(state: State, stmt: string): void {
  const m = stmt.match(DROP_TABLE_RE);
  if (!m) return;
  for (const entry of m[1].split(",")) {
    const table = normTable(entry);
    state.tables.delete(table);
    state.selectPrivileges.delete(table);
    state.rls.delete(table);
    state.disabledRls.delete(table);
    for (const [key, policy] of state.policies) {
      if (policy.table === table) state.policies.delete(key);
    }
  }
}

const DEFAULT_PRIVILEGES_RE =
  /^alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+[\w\x22,\s]+?\s+)?(?:in\s+schema\s+([\w\x22,\s]+?)\s+)?(grant|revoke)\s+([\w\s,]+?)\s+on\s+tables\s+(?:to|from)\s+([\w\x22,\s]+)/i;

/** ALTER DEFAULT PRIVILEGES [IN SCHEMA public] REVOKE SELECT|ALL ON TABLES FROM anon: later tables get no grant. */
function applyDefaultPrivileges(state: State, stmt: string): void {
  const m = stmt.match(DEFAULT_PRIVILEGES_RE);
  if (!m || /^grant option for /i.test(m[3])) return;
  if (!/\b(select|all)\b/i.test(m[3]) || !rolesOf(m[4]).includes("anon")) return;
  if (m[1] !== undefined && !rolesOf(m[1]).includes("public")) return;
  state.defaultsRevoked = m[2].toLowerCase() === "revoke";
}

function applyStatement(state: State, raw: string, location: SqlLocation): void {
  const stmt = raw.trim().replace(/\s+/g, " ");
  const create = stmt.match(CREATE_TABLE_RE);
  if (create) return createTable(state, normTable(create[1]), columnsOf(create[2]), location);
  const alter = stmt.match(ALTER_TABLE_RE);
  if (alter) return applyAlter(state, normTable(alter[1]), alter[2], location);
  const drop = stmt.match(DROP_POLICY_RE);
  if (drop) {
    state.policies.delete(policyKey(normTable(drop[2]), drop[1]));
    return;
  }
  if (/^create\s+policy\b/i.test(stmt)) return applyPolicy(state, stmt, location);
  if (/^(?:grant|revoke)\b/i.test(stmt))
    return applySelectPrivileges(state.selectPrivileges, state.tables.keys(), stmt, location);
  if (/^drop\s+table\b/i.test(stmt)) return dropTables(state, stmt);
  if (/^alter\s+default\s+privileges\b/i.test(stmt)) applyDefaultPrivileges(state, stmt);
}

function personalOf(state: State, table: string): string[] {
  const limit = readableColumns(state.selectPrivileges.get(table));
  return [...(state.tables.get(table) ?? [])]
    .filter((c) => (limit === undefined || limit.has(c)) && PERSONAL_COLUMN.test(c))
    .sort();
}

/** Tables an authenticated policy opens, except where the anon row already covers the exposure. */
function signedInTables(state: State, anonReadable: AnonReadableTable[]): ReadableTable[] {
  const anonColumns = new Map(
    anonReadable.map(({ table, personalColumns }) => [table, personalColumns]),
  );
  const via = new Map<string, string[]>();
  for (const [key, p] of state.policies) {
    if (!p.signedIn) continue;
    const how = `policy "${key.split("\u0000")[1]}" (TO authenticated USING true)`;
    via.set(p.table, [...(via.get(p.table) ?? []), how]);
  }
  return [...via.entries()]
    .map(([table, how]) => ({
      table,
      personalColumns: [...(state.tables.get(table) ?? [])]
        .filter((c) => PERSONAL_COLUMN.test(c))
        .sort(),
      via: how,
    }))
    .filter(({ table, personalColumns }) => {
      const covered = anonColumns.get(table);
      return !covered || personalColumns.some((column) => !covered.includes(column));
    })
    .sort((a, b) => a.table.localeCompare(b.table));
}

function summarise(state: State): Omit<AnonAnalysis, "incomplete"> {
  const paths = new Map<string, { via: Set<string>; sources: SourceEvidence[] }>();
  const note = (table: string, how: string, location: SqlLocation, rule: string) => {
    const path = paths.get(table) ?? { via: new Set<string>(), sources: [] };
    path.via.add(how);
    path.sources.push(reportedSourcePosition(location.file, location.line, rule));
    paths.set(table, path);
  };
  const noteGrant = (table: string, how: string, location: SqlLocation, rule: string) => {
    if (state.rls.has(table)) return;
    note(table, how, location, rule);
    const disabled = state.disabledRls.get(table);
    if (disabled) note(table, how, disabled, "rls-disabled");
  };
  for (const [key, p] of state.policies) {
    if (p.open)
      note(
        p.table,
        `policy "${key.split("\u0000")[1]}" (USING true)`,
        p.location,
        "anon-open-policy",
      );
  }
  for (const [table, selected] of state.selectPrivileges) {
    for (const location of selectSources(selected)) {
      const how =
        location.pattern === "supabase-default-anon-grant"
          ? "Supabase default grant to anon, row level security not enabled"
          : "GRANT SELECT permits anonymous access without row level security";
      noteGrant(table, how, location, location.pattern);
    }
  }
  const readable = [...paths.entries()]
    .map(([table, path]) => ({
      table,
      personalColumns: personalOf(state, table),
      via: [...path.via],
      evidence: collectSourceEvidence(path.sources),
    }))
    .sort((a, b) => a.table.localeCompare(b.table));
  return { readable, signedIn: signedInTables(state, readable) };
}

/** Pure: apply the sources in the order given and list the tables anonymous readers can select from. */
export function analyzeAnonAccess(
  sources: SqlSource[],
  options: AnonAccessOptions = {},
): AnonAnalysis {
  const state: State = {
    tables: new Map(),
    rls: new Set(),
    disabledRls: new Map(),
    policies: new Map(),
    selectPrivileges: new Map(),
    defaultsRevoked: false,
    supabase: options.supabase === true,
  };
  const incomplete: string[] = [];
  for (const source of sources) {
    const { statements, unterminated } = splitStatements(source.text);
    if (unterminated) incomplete.push(source.file);
    for (const stmt of statements)
      applyStatement(state, stmt.text, { file: source.file, line: stmt.line });
  }
  return { ...summarise(state), incomplete };
}

interface Collected {
  sources: SqlSource[];
  oversize: string[];
  /** Files that could not be opened or read, for example one replaced by a symlink after it was listed. */
  unreadable: string[];
  truncated: boolean;
}

/**
 * Open once and check the size and read through the same handle, so the file cannot change between
 * the check and the read. A link is refused where the platform supports it.
 */
async function readSqlFile(full: string): Promise<string | "oversize" | "unreadable"> {
  let handle;
  try {
    handle = await open(full, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const info = await handle.stat();
    if (!info.isFile()) return "unreadable";
    if (info.size > MAX_SQL_BYTES) return "oversize";
    return await handle.readFile("utf8");
  } catch {
    return "unreadable";
  } finally {
    await handle?.close();
  }
}

async function collectSql(root: string): Promise<Collected> {
  const found: string[] = [];
  const oversize: string[] = [];
  const unreadable: string[] = [];
  let truncated = false;
  async function walk(dir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      unreadable.push(relative(root, dir).split(sep).join("/") || ".");
      return;
    }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const full = join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) await walk(full);
      } else if (e.isFile() && e.name.toLowerCase().endsWith(".sql")) {
        if (found.length >= MAX_SQL_FILES) truncated = true;
        else found.push(full);
      }
    }
  }
  await walk(root);
  const sources: SqlSource[] = [];
  for (const full of found.sort()) {
    const rel = relative(root, full).split(sep).join("/");
    const read = await readSqlFile(full);
    if (read === "oversize") oversize.push(rel);
    else if (read === "unreadable") unreadable.push(rel);
    else sources.push({ file: rel, text: read });
  }
  return { sources, oversize, unreadable, truncated };
}

const SUPABASE_PACKAGES = ["@supabase/supabase-js", "supabase"];

/**
 * The signals `kit monkey-test` uses for Supabase, without its free-text match: a Supabase CLI
 * project (`supabase/config.toml`) or a Supabase package in package.json.
 */
async function isSupabaseProject(root: string): Promise<boolean> {
  try {
    await access(join(root, "supabase", "config.toml"));
    return true;
  } catch {
    // not a Supabase CLI project; fall through to package.json
  }
  try {
    const pkg = JSON.parse(await readFile(join(root, "package.json"), "utf8")) as Record<
      string,
      Record<string, string> | undefined
    >;
    const deps = { ...pkg.dependencies, ...pkg.devDependencies };
    return SUPABASE_PACKAGES.some((name) => name in deps);
  } catch {
    return false;
  }
}

function notReadReason(c: Pick<Collected, "oversize" | "unreadable" | "truncated">): string | null {
  const parts: string[] = [];
  if (c.oversize.length) {
    parts.push(
      `${c.oversize.map(sanitizeDisplayText).join(", ")} is larger than ${MAX_SQL_BYTES} bytes and was not read`,
    );
  }
  if (c.unreadable.length)
    parts.push(`${c.unreadable.map(sanitizeDisplayText).join(", ")} could not be read`);
  if (c.truncated) parts.push(`more than ${MAX_SQL_FILES} SQL files, the rest were not read`);
  return parts.length ? parts.join("; ") : null;
}

export async function checkAnonAccess(root: string): Promise<SecurityCheckResult> {
  return (await checkDatabaseAccess(root))[0];
}

/** Return both exposure rows from one read of the SQL files. */
export async function checkDatabaseAccess(
  root: string,
): Promise<[SecurityCheckResult, SecurityCheckResult]> {
  const both = (r: Omit<SecurityCheckResult, "category" | "name">) =>
    [ANON_ACCESS_CHECK, SIGNED_IN_ACCESS_CHECK].map((name) => ({
      ...r,
      category: "exposure",
      name,
    })) as [SecurityCheckResult, SecurityCheckResult];
  const collected = await collectSql(root);
  const { sources } = collected;
  const readGap = notReadReason(collected);
  if (sources.length === 0) {
    if (readGap)
      return both(
        withIncompleteNote({ ...BASE, status: "pass", detail: "" }, readGap, "unavailable"),
      );
    return both({
      status: "skip",
      evidenceStatus: "missing",
      detail: "no SQL files in the project, nothing to read policies from",
    });
  }
  const analysis = analyzeAnonAccess(sources, { supabase: await isSupabaseProject(root) });
  const count = `${sources.length} SQL file${sources.length === 1 ? "" : "s"}`;
  const declared = await loadPublicTables(root, normTable);
  const parseGap = analysis.incomplete.length
    ? `unterminated quote, comment or dollar quote in ${analysis.incomplete.map(sanitizeDisplayText).join(", ")}`
    : "";
  const gap = [readGap, parseGap].filter(Boolean).join(". ");
  return [
    withIncompleteNote(resultFor(analysis.readable, count, declared), gap),
    withIncompleteNote(signedInResult(analysis.signedIn, count, declared), gap),
  ];
}

const BASE = { category: "exposure", name: ANON_ACCESS_CHECK } as const;
const SUGGESTION =
  "Enable row level security on each listed table and replace USING (true) with a row-scoped condition, or move personal columns to a table anon cannot read. If a table without personal columns is public on purpose, declare it under [anon_access.public] in .kit.toml with a reason. Run `kit check --category security` again after the migration.";

function resultFor(
  all: AnonReadableTable[],
  count: string,
  declared: PublicTables,
): SecurityCheckResult {
  // A declaration never covers a table with a personal-looking column.
  const accepted = all.filter((t) => !t.personalColumns.length && declared.reasons.has(t.table));
  const readable = all.filter((t) => !accepted.includes(t));
  const notes: string[] = [];
  if (accepted.length) {
    notes.push(`${accepted.length} declared public: ${accepted.map((t) => t.table).join(", ")}`);
  }
  if (declared.noReason.length) {
    notes.push(
      `ignored [anon_access.public] entries with no reason: ${declared.noReason.join(", ")}`,
    );
  }
  const suffix = notes.length ? ` (${notes.join("; ")})` : "";
  if (readable.length === 0 && declared.noReason.length === 0) {
    const what = accepted.length ? "no undeclared table" : "no table";
    return { ...BASE, status: "pass", detail: `${what} is readable by anon in ${count}${suffix}` };
  }
  if (readable.length === 0) {
    return {
      ...BASE,
      status: "warn",
      severity: "low",
      detail: `no undeclared table is readable by anon in ${count}${suffix}`,
      suggestion: "Give each [anon_access.public] entry in .kit.toml a reason.",
    };
  }
  const list = readable.map(describeReadableTable).join("; ");
  const findingSources: FindingSource[] = readable.map(({ personalColumns, evidence }) => ({
    severity: personalColumns.length ? "high" : "medium",
    evidence,
  }));
  if (readable.some((t) => t.personalColumns.length > 0)) {
    return {
      ...BASE,
      status: "fail",
      severity: "high",
      hasFindings: true,
      findingSources,
      detail: `anon can read ${readable.length} table(s) in ${count}: ${list}${suffix}`,
      suggestion: SUGGESTION,
    };
  }
  return {
    ...BASE,
    status: "warn",
    severity: "medium",
    hasFindings: true,
    findingSources,
    detail: `anon can read ${readable.length} table(s) in ${count}, none with a personal-looking column: ${list}${suffix}`,
    suggestion: SUGGESTION,
  };
}

/**
 * Preserve findings from readable SQL. Partial coverage is a scanner gate issue.
 */
function withIncompleteNote(
  result: SecurityCheckResult,
  gap: string,
  evidenceStatus: "partial" | "unavailable" = "partial",
): SecurityCheckResult {
  if (!gap)
    return { ...result, evidenceStatus: result.hasFindings ? "complete" : "complete-empty" };
  const note = `scan incomplete: ${gap}`;
  const detail = result.status === "pass" ? note : `${result.detail}. ${note}`;
  const partial = { ...result, detail, scanIncomplete: true, evidenceStatus } as const;
  if (result.status === "fail") return partial;
  return { ...partial, status: "warn", didNotRun: true };
}
