import { columnsOf, normTable, splitTopLevel } from "./anon-sql-statements.js";

const anonRoles = ["anon", "public"] as const;
type AnonRole = (typeof anonRoles)[number];
export type SqlLocation = { file: string; line: number };
type SelectSource = SqlLocation & { pattern: string };
type RoleSelect = { table?: SelectSource; columns: Map<string, SelectSource> };
type TableSelect = Partial<Record<AnonRole, RoleSelect>>;
export type SelectPrivileges = Map<string, TableSelect>;

/** Text after a role can include a grant option, CASCADE, or RESTRICT. */
export function rolesOf(clause?: string): string[] {
  return (clause || "public")
    .split(",")
    .map((role) => role.replaceAll('"', "").trim().toLowerCase().split(" ")[0])
    .filter(Boolean);
}

export function isPublicTable(table: string): boolean {
  return !table.includes(".");
}

function roleSelect(privileges: SelectPrivileges, table: string, role: AnonRole): RoleSelect {
  const selected = privileges.get(table) ?? {};
  privileges.set(table, selected);
  return (selected[role] ??= { columns: new Map() });
}

export function grantDefaultAnonSelect(
  privileges: SelectPrivileges,
  table: string,
  location: SqlLocation,
): void {
  roleSelect(privileges, table, "anon").table ??= {
    ...location,
    pattern: "supabase-default-anon-grant",
  };
}

const GRANT = /^grant\s+(.+?)\s+on\s+(?:table\s+)?(.+?)\s+to\s+([\w\x22,\s]+)/i;
const REVOKE = /^revoke\s+(.+?)\s+on\s+(?:table\s+)?(.+?)\s+from\s+([\w\x22,\s]+)/i;
const SELECT = /^(?:select|all(?:\s+privileges)?)(?:\s*\(([^)]*)\))?$/i;
const SCHEMA_TABLES = /^all\s+tables\s+in\s+schema\s+(.+)$/i;
const SCHEMA_IDENTIFIER = /\x22(?:[^\x22]|\x22\x22)*\x22|[^\s,\x22]+/g;

function schemaTargets(
  schemas: string,
  tables: Iterable<string>,
  grantedTables: Iterable<string>,
): string[] {
  for (const [name] of schemas.matchAll(SCHEMA_IDENTIFIER)) {
    if (name === '"public"' || name.toLowerCase() === "public")
      return [...new Set([...tables, ...grantedTables])].filter(isPublicTable);
  }
  return [];
}

function selection(text: string): { columns?: string[] } | undefined {
  const select = splitTopLevel(text).flatMap<string | undefined>((part) => {
    const match = part.trim().match(SELECT);
    return match ? [match[1]] : [];
  });
  if (!select.length) return undefined;
  if (select.includes(undefined)) return {};
  return { columns: select.flatMap((part) => columnsOf(part ?? "")) };
}

function applyToRole(
  selected: RoleSelect,
  columns: string[] | undefined,
  source?: SelectSource,
): void {
  if (!columns) {
    selected.table = source;
    if (!source) selected.columns.clear();
    return;
  }
  for (const column of columns) {
    if (source) selected.columns.set(column, source);
    else selected.columns.delete(column);
  }
}

export function applySelectPrivileges(
  privileges: SelectPrivileges,
  tables: Iterable<string>,
  statement: string,
  location: SqlLocation,
): void {
  const grant = statement.match(GRANT);
  const change = grant ?? statement.match(REVOKE);
  if (!change || (!grant && /^grant option for /i.test(change[1]))) return;
  const select = selection(change[1]);
  if (!select) return;
  const roles = rolesOf(change[3]);
  const schemas = change[2].trim().match(SCHEMA_TABLES)?.[1];
  const targets =
    schemas === undefined
      ? change[2].split(",").map(normTable)
      : schemaTargets(schemas, tables, privileges.keys());
  const pattern = select.columns
    ? "anon-column-grant"
    : schemas !== undefined
      ? "anon-schema-grant"
      : "anon-select-grant";
  const source = grant ? { ...location, pattern } : undefined;
  for (const table of targets) {
    for (const role of anonRoles) {
      if (roles.includes(role))
        applyToRole(roleSelect(privileges, table, role), select.columns, source);
    }
  }
}

export function readableColumns(selected?: TableSelect): Set<string> | undefined {
  if (!selected || Object.values(selected).some(({ table }) => table)) return undefined;
  return new Set(Object.values(selected).flatMap(({ columns }) => [...columns.keys()]));
}

/** Column grants retain the source of the original grant after a rename. */
export function renameSelectColumn(
  privileges: SelectPrivileges,
  table: string,
  oldName: string,
  newName: string,
): "moved" | "absent" | "conflict" {
  const roles = Object.values(privileges.get(table) ?? {});
  if (roles.some(({ columns }) => columns.has(newName))) return "conflict";
  let moved = false;
  for (const { columns } of roles) {
    const source = columns.get(oldName);
    if (!source) continue;
    columns.delete(oldName);
    columns.set(newName, source);
    moved = true;
  }
  return moved ? "moved" : "absent";
}

export function selectSources(selected: TableSelect): SelectSource[] {
  return Object.values(selected).flatMap(({ table, columns }) =>
    table ? [table] : [...columns.values()],
  );
}
