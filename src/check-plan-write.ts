/**
 * Plan and payment columns a customer can write, read statically from a Supabase project's SQL.
 *
 * Row level security decides which rows a user may change, not which columns. A policy such as
 * "admins update their own organization" on a table that also holds `subscription_plan` lets a
 * customer set their own plan straight against the database, whatever the pages show. The same goes
 * for "the system can update" with `USING (true)`: the service key skips policies and needs none, so
 * such a policy only opens the table to everyone else.
 *
 * A column counts as protected when the browser roles have no grant on it, when a `BEFORE` trigger
 * names it and raises or puts the old value back, or when the policy's own check names it. A policy
 * only for the service role or a superadmin is not a customer's. Not read: functions that run as
 * their owner, tables without row level security (the anonymous row reports those), and policies
 * created outside the SQL files.
 */
import type { SqlSource } from "./check-anon-access.js";
import { columnsOf, normTable, splitStatements } from "./anon-sql-statements.js";
import type { SqlLocation } from "./anon-sql-privileges.js";
import { sanitizeDisplayText } from "./display-text.js";
import { parsePolicy, type SqlPolicy } from "./policy-sql.js";
import { collectSourceEvidence, reportedSourcePosition } from "./reported-source-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import { WritePrivileges, type WriteCommand } from "./write-privileges.js";

export const PLAN_WRITE_CHECK = "customer-writable plan columns";

/** Names that say plan or payment on any table. */
const PLAN_COLUMN =
  /^(?:subscription|billing|membership)_(?:plan|tier|status)(?:_id)?$|^purchased_(?!at$|by$)|_purchased$|^paid_(?:until|through)$|^(?:free_period|trial|subscription|premium|pro)_(?:end|ends|ends_at|end_at|until|expires_at)$|^(?:subscription_)?current_period_end$|^stripe_(?:customer|subscription)_id$/;

/** Names that say it only on a table about the customer: a song can be premium, a course has credits. */
const PLAN_COLUMN_OF_ACCOUNT =
  /^(?:current_|account_)?(?:plan|tier)(?:_id)?$|(?:^|_)credits?(?:_(?:balance|remaining|left))?$|^is_(?:premium|pro|paid|subscribed)$/;
const ACCOUNT_TABLE =
  /user|profile|account|org|tenant|team|compan|customer|member|workspace|club|subscription|licen[cs]e|wallet|entitlement/;

const isPlanColumn = (table: string, column: string) =>
  PLAN_COLUMN.test(column) || (ACCOUNT_TABLE.test(table) && PLAN_COLUMN_OF_ACCOUNT.test(column));

interface Trigger {
  table: string;
  fn: string;
  commands: WriteCommand[];
  /** `UPDATE OF a, b`: an update of another column does not fire it. */
  of?: string[];
}

interface State {
  tables: Map<string, Set<string>>;
  policies: Map<string, SqlPolicy & { location: SqlLocation }>;
  triggers: Map<string, Trigger>;
  functions: Map<string, string>;
  privileges: WritePrivileges;
}

export interface WritablePlan {
  table: string;
  columns: string[];
  policy: string;
  location: SqlLocation;
}

const CREATE_TABLE_RE = /^create\s+table\s+(?:if\s+not\s+exists\s+)?([^\s(]+)\s*\(([\s\S]*)\)/i;
const ALTER_TABLE_RE = /^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(\S+)\s+([\s\S]*)$/i;
const DROP_TABLE_RE = /^drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i;
const DROP_ON_RE =
  /^drop\s+(policy|trigger)\s+(?:if\s+exists\s+)?(\x22[^\x22]+\x22|\S+)\s+on\s+(\S+)/i;
const FUNCTION_RE = /^create\s+(?:or\s+replace\s+)?function\s+([^\s(]+)\s*\(([\s\S]*)$/i;
const TRIGGER_RE =
  /^create\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+(\x22[^\x22]+\x22|\S+)\s+before\s+(.+?)\s+on\s+(\S+)\s[\s\S]*?\bexecute\s+(?:function|procedure)\s+([^\s(]+)/i;
const COLUMN_CHANGE_RE =
  /\b(add|drop)\s+column\s+(?:if\s+(?:not\s+)?exists\s+)?\x22?([A-Za-z_]\w*)\x22?/gi;

const nameKey = (table: string, name: string) =>
  `${table}\u0000${name.replaceAll('"', "").toLowerCase()}`;

function createTable(state: State, name: string, body: string): void {
  const table = normTable(name);
  const known = state.tables.get(table);
  // A repository can hold two databases with one table name: read the columns of both.
  state.tables.set(table, new Set([...(known ?? []), ...columnsOf(body)]));
  if (!known) state.privileges.createTable(table);
}

function alterTable(state: State, name: string, action: string): void {
  const columns = state.tables.get(normTable(name));
  for (const [, verb, column] of action.matchAll(COLUMN_CHANGE_RE)) {
    if (verb.toLowerCase() === "add") columns?.add(column.toLowerCase());
    else columns?.delete(column.toLowerCase());
  }
}

function dropTables(state: State, list: string): void {
  for (const table of list.split(",").map(normTable)) {
    state.tables.delete(table);
    state.privileges.dropTable(table);
    for (const owned of [state.policies, state.triggers]) {
      for (const [key, { table: on }] of owned) if (on === table) owned.delete(key);
    }
  }
}

function addTrigger(state: State, m: RegExpMatchArray): void {
  const events = m[2].toLowerCase();
  const of = events.match(/\bupdate\s+of\s+(.+?)(?:\s+or\s|$)/)?.[1];
  const table = normTable(m[3]);
  state.triggers.set(nameKey(table, m[1]), {
    table,
    fn: normTable(m[4]),
    commands: (["insert", "update"] as const).filter((c) => new RegExp(`\\b${c}\\b`).test(events)),
    of: of?.split(",").map((c) => c.replaceAll('"', "").trim()),
  });
}

/** `ALTER POLICY` keeps the command and replaces only the parts it names. */
function alterPolicy(state: State, stmt: string): true {
  const change = parsePolicy(stmt.replace(/^alter/i, "create"));
  const key = change && nameKey(change.table, change.name);
  const old = key === undefined ? undefined : state.policies.get(key);
  if (!change || !key || !old || /\brename\s+to\s+\S+$/i.test(stmt)) return true;
  state.policies.set(key, {
    ...old,
    roles: change.namesRoles ? change.roles : old.roles,
    using: change.using ?? old.using,
    check: change.check ?? old.check,
  });
  return true;
}

/** Apply a statement that defines a policy, a trigger or a function. True when it was one. */
function applyDefinition(state: State, full: string, location: SqlLocation): boolean {
  const policy = parsePolicy(full);
  if (policy) state.policies.set(nameKey(policy.table, policy.name), { ...policy, location });
  if (/^alter\s+policy\b/i.test(full)) return alterPolicy(state, full);
  const fn = full.match(FUNCTION_RE);
  if (fn) state.functions.set(normTable(fn[1]), fn[2]);
  const trigger = fn ? null : full.match(TRIGGER_RE);
  if (trigger) addTrigger(state, trigger);
  const drop = full.match(DROP_ON_RE);
  if (drop) {
    const owned = drop[1].toLowerCase() === "policy" ? state.policies : state.triggers;
    owned.delete(nameKey(normTable(drop[3]), drop[2]));
  }
  return Boolean(policy ?? fn ?? trigger ?? drop);
}

/** `plain` has empty strings and no function bodies, so a comma or bracket in them cannot mislead. */
function applyStatement(state: State, plain: string, full: string, location: SqlLocation): void {
  if (applyDefinition(state, full, location)) return;
  const create = plain.match(CREATE_TABLE_RE);
  if (create) return createTable(state, create[1], create[2]);
  const alter = plain.match(ALTER_TABLE_RE);
  if (alter) return alterTable(state, alter[1], alter[2]);
  const drop = plain.match(DROP_TABLE_RE);
  if (drop) return dropTables(state, drop[1]);
  if (/^alter\s+default\s/i.test(plain)) state.privileges.applyDefaults(plain);
  else state.privileges.apply(plain, state.tables.keys());
}

const TOKEN_RE = /'(?:[^']|'')*'|[()]|\bor\b|[^()']+?(?=\bor\b|[()']|$)/gi;
const STEP: Record<string, number> = { "(": 1, ")": -1 };

/** Split at each OR outside brackets and strings. */
function splitAtOr(expression: string): string[] {
  const parts = [""];
  let depth = 0;
  for (const token of expression.match(TOKEN_RE) ?? []) {
    depth += STEP[token] ?? 0;
    if (depth === 0 && /^or$/i.test(token)) parts.push("");
    else parts[parts.length - 1] += token;
  }
  return parts;
}

/** False for `a) and (b`, which is what is left of `(a) and (b)` without its outer brackets. */
function balanced(text: string): boolean {
  let depth = 0;
  return (text.match(TOKEN_RE) ?? []).every((token) => (depth += STEP[token] ?? 0) >= 0);
}

/** The ways to meet a condition: its top-level OR parts, without brackets around the whole text. */
function alternatives(expression: string): string[] {
  const parts = splitAtOr(expression);
  const inner = parts.length === 1 ? parts[0].trim().match(/^\(([\s\S]*)\)$/)?.[1] : undefined;
  return inner !== undefined && balanced(inner) ? alternatives(inner) : parts;
}

const NOT_A_CUSTOMER = /service_role|super_?admin|platform_?admin|^\W*false\W*$/i;

/** True when every way to meet the condition needs the service role or a superadmin, or none exists. */
function closedToCustomers(expression: string | undefined): boolean {
  return (
    expression !== undefined && alternatives(expression).every((part) => NOT_A_CUSTOMER.test(part))
  );
}

const covers = (policy: SqlPolicy, command: WriteCommand) =>
  policy.command === "all" || policy.command === command;

const names = (text: string | undefined, column: string) =>
  text !== undefined && new RegExp(`(?<![\\w$])${column}(?![\\w$])`, "i").test(text);

/** Postgres checks the new row against WITH CHECK, and against USING when there is none. */
const newRowCheck = (policy: SqlPolicy) => policy.check ?? policy.using;

function guardedByTrigger(
  state: State,
  table: string,
  command: WriteCommand,
  column: string,
): boolean {
  return [...state.triggers.values()].some((t) => {
    if (t.table !== table || !t.commands.includes(command)) return false;
    if (command === "update" && t.of && !t.of.includes(column)) return false;
    const body = state.functions.get(t.fn)?.replace(/--[^\n]*/g, "");
    if (!names(body, column)) return false;
    // At the start of a statement: `IF NEW.plan = OLD.plan` compares and protects nothing.
    const reset = new RegExp(
      `(?:;|\\bbegin|\\bthen|\\belse)\\s*new\\.${column}\\s*:?=\\s*old\\.`,
      "i",
    );
    return /\braise\s+exception\b/i.test(body!) || reset.test(body!);
  });
}

function guardedByRestrictive(state: State, role: string, command: WriteCommand, p: SqlPolicy) {
  const others = [...state.policies.values()].filter(
    (r) =>
      r.restrictive &&
      r.table === p.table &&
      covers(r, command) &&
      (r.roles.includes(role) || r.roles.includes("public")),
  );
  return (column: string) =>
    others.some((r) => closedToCustomers(newRowCheck(r)) || names(newRowCheck(r), column));
}

function writableColumns(state: State, policy: SqlPolicy): string[] {
  const roles = policy.roles.includes("public")
    ? ["anon", "authenticated"]
    : policy.roles.filter((r) => r === "anon" || r === "authenticated");
  const plan = [...(state.tables.get(policy.table) ?? [])].filter((c) =>
    isPlanColumn(policy.table, c),
  );
  const open = (column: string, role: string, command: WriteCommand) =>
    state.privileges.allows(policy.table, role, command, column) &&
    !guardedByTrigger(state, policy.table, command, column) &&
    !guardedByRestrictive(state, role, command, policy)(column);
  return plan
    .filter((column) => !names(newRowCheck(policy), column))
    .filter((column) =>
      roles.some((role) =>
        (["insert", "update"] as const).some((c) => covers(policy, c) && open(column, role, c)),
      ),
    )
    .sort();
}

/** Pure: apply the sources in the order given and list the policies that open a plan column. */
export function analyzePlanWrites(sources: SqlSource[]): WritablePlan[] {
  const state: State = {
    tables: new Map(),
    policies: new Map(),
    triggers: new Map(),
    functions: new Map(),
    privileges: new WritePrivileges(),
  };
  for (const { file, text } of sources) {
    const plain = splitStatements(text).statements;
    const full = splitStatements(text, { keepQuoted: true }).statements;
    plain.forEach(({ text: stmt, line }, i) => {
      const flat = stmt.trim().replace(/\s+/g, " ");
      applyStatement(state, flat, full[i].text.trim(), { file, line });
    });
  }
  const found: WritablePlan[] = [];
  for (const policy of state.policies.values()) {
    if (policy.restrictive || closedToCustomers(policy.using) || closedToCustomers(policy.check))
      continue;
    const columns = writableColumns(state, policy);
    if (columns.length)
      found.push({ table: policy.table, columns, policy: policy.name, location: policy.location });
  }
  return found.sort((a, b) => a.table.localeCompare(b.table) || a.policy.localeCompare(b.policy));
}

const SUGGESTION =
  "Row level security limits rows, not columns. Keep plan and payment columns out of reach: a BEFORE INSERT OR UPDATE trigger that refuses a change to them unless the caller is the service role, or REVOKE the table-wide INSERT and UPDATE from authenticated and anon and GRANT them on the other columns only. A REVOKE on a single column does nothing while the table-wide grant stays. A policy meant for a server or webhook can be dropped: the service key skips policies. Prove it with a test that signs in as a customer and is refused.";

/** One row for a Supabase project: a warning, since whether a column decides a price is for a person to say. */
export function planWriteResult(sources: SqlSource[], count: string): SecurityCheckResult {
  const base = { category: "exposure", name: PLAN_WRITE_CHECK } as const;
  const found = analyzePlanWrites(sources);
  if (found.length === 0)
    return {
      ...base,
      status: "pass",
      detail: `no policy lets a customer write a plan or payment column in ${count}, as far as the names tell`,
    };
  const list = found.map(
    (f) =>
      `${f.table} (${f.columns.join(", ")}) through policy "${sanitizeDisplayText(f.policy)}" at ${sanitizeDisplayText(f.location.file)}:${f.location.line}`,
  );
  return {
    ...base,
    status: "warn",
    severity: "medium",
    hasFindings: true,
    findingSources: found.map(({ location }) => ({
      severity: "medium",
      evidence: collectSourceEvidence([
        reportedSourcePosition(location.file, location.line, "plan-column-write"),
      ]),
    })),
    detail: `a customer may write their own plan or payment columns in ${count}: ${list.join("; ")}`,
    suggestion: SUGGESTION,
  };
}
