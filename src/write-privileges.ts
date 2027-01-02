/**
 * Which columns the two browser roles of a Supabase project may insert and update, from the
 * `GRANT`, `REVOKE` and `ALTER DEFAULT PRIVILEGES` statements of its SQL files.
 *
 * A new table in `public` starts with every privilege granted to `anon` and `authenticated`. Taking
 * one column away, `REVOKE UPDATE (plan) …`, changes nothing while the grant on the whole table
 * stays, which is how Postgres works, so it does not count as protection here either.
 */
import { isPublicTable, rolesOf } from "./anon-sql-privileges.js";
import { columnsOf, normTable, splitTopLevel } from "./anon-sql-statements.js";

export type WriteCommand = "insert" | "update";
const COMMANDS: WriteCommand[] = ["insert", "update"];
const TRACKED = ["anon", "authenticated", "public"];

/** `all`: every column. Otherwise only the named ones. */
interface Grant {
  all: boolean;
  columns: Set<string>;
}

const GRANT_RE =
  /^(grant|revoke)\s+(.+?)\s+on\s+(?:table\s+)?(.+?)\s+(?:to|from)\s+([\w\x22,\s]+)/i;
const ALL_TABLES_RE = /^all\s+tables\s+in\s+schema\s+\x22?public\x22?$/i;
const DEFAULTS_RE =
  /^alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+[\w\x22,\s]+?\s+)?(?:in\s+schema\s+([\w\x22,\s]+?)\s+)?(grant|revoke)\s+([\w\s,]+?)\s+on\s+tables\s+(?:to|from)\s+([\w\x22,\s]+)/i;
const PRIVILEGE_RE = /^(insert|update|all(?:\s+privileges)?)(?:\s*\(([^)]*)\))?$/i;

/** The commands a privilege list names, each with its columns, or undefined for the whole table. */
function commandsOf(list: string): Map<WriteCommand, string[] | undefined> {
  const named = new Map<WriteCommand, string[] | undefined>();
  for (const part of splitTopLevel(list)) {
    const m = part.trim().match(PRIVILEGE_RE);
    if (!m) continue;
    const columns = m[2] === undefined ? undefined : columnsOf(m[2]);
    for (const command of COMMANDS) {
      if (m[1].toLowerCase() === command || /^all/i.test(m[1])) named.set(command, columns);
    }
  }
  return named;
}

export class WritePrivileges {
  private readonly grants = new Map<string, Grant>();
  private readonly defaults = new Set(
    ["anon", "authenticated"].flatMap((role) => COMMANDS.map((c) => `${role} ${c}`)),
  );

  private grant(table: string, role: string, command: WriteCommand): Grant {
    const key = `${table}\u0000${role} ${command}`;
    const found = this.grants.get(key) ?? { all: false, columns: new Set<string>() };
    this.grants.set(key, found);
    return found;
  }

  /** A new table takes the default grants that are in force. Other schemas get none. */
  createTable(table: string): void {
    if (!isPublicTable(table)) return;
    for (const role of TRACKED) {
      for (const command of COMMANDS) {
        if (this.defaults.has(`${role} ${command}`)) this.grant(table, role, command).all = true;
      }
    }
  }

  dropTable(table: string): void {
    for (const key of this.grants.keys()) {
      if (key.startsWith(`${table}\u0000`)) this.grants.delete(key);
    }
  }

  applyDefaults(stmt: string): void {
    const m = stmt.match(DEFAULTS_RE);
    if (!m || (m[1] !== undefined && !rolesOf(m[1]).includes("public"))) return;
    for (const command of commandsOf(m[3]).keys()) {
      for (const role of rolesOf(m[4])) {
        if (m[2].toLowerCase() === "grant") this.defaults.add(`${role} ${command}`);
        else this.defaults.delete(`${role} ${command}`);
      }
    }
  }

  /** `tables`: the tables that exist now, for `ON ALL TABLES IN SCHEMA public`. */
  apply(stmt: string, tables: Iterable<string>): void {
    const m = stmt.match(GRANT_RE);
    if (!m || /^grant\s+option\s+for\b/i.test(m[2])) return;
    const target = m[3].trim();
    const targets = ALL_TABLES_RE.test(target)
      ? [...tables].filter(isPublicTable)
      : target.split(",").map(normTable);
    const roles = rolesOf(m[4]).filter((role) => TRACKED.includes(role));
    for (const [command, columns] of commandsOf(m[2])) {
      for (const table of targets) {
        for (const role of roles)
          change(this.grant(table, role, command), m[1].toLowerCase() === "grant", columns);
      }
    }
  }

  allows(table: string, role: string, command: WriteCommand, column: string): boolean {
    return [role, "public"].some((holder) => {
      const held = this.grants.get(`${table}\u0000${holder} ${command}`);
      return held !== undefined && (held.all || held.columns.has(column));
    });
  }
}

function change(held: Grant, grant: boolean, columns: string[] | undefined): void {
  if (columns === undefined) {
    held.all = grant;
    if (!grant) held.columns.clear();
    return;
  }
  for (const column of columns) {
    if (grant) held.columns.add(column);
    else held.columns.delete(column);
  }
}
