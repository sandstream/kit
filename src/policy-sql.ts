/** Read one `CREATE POLICY` statement: who it is for, which command, and its two conditions. */
import { rolesOf } from "./anon-sql-privileges.js";
import { normTable } from "./anon-sql-statements.js";

export type PolicyCommand = "all" | "select" | "insert" | "update" | "delete";

export interface SqlPolicy {
  name: string;
  table: string;
  command: PolicyCommand;
  /** Lower case; `public` when the policy names no role. */
  roles: string[];
  /** False when `roles` is the default, which an `ALTER POLICY` must not apply. */
  namesRoles: boolean;
  restrictive: boolean;
  /** The text inside USING ( … ). */
  using?: string;
  /** The text inside WITH CHECK ( … ). */
  check?: string;
}

const POLICY_HEAD_RE = /^create\s+policy\s+(\x22[^\x22]+\x22|\S+)\s+on\s+(\S+)([\s\S]*)$/i;
const CONDITION_RE = /\b(?:using|with\s+check)\s*\(/i;
const COMMAND_RE = /\bfor\s+(all|select|insert|update|delete)\b/i;
const TO_RE = /\bto\s+([\w\x22,\s]+)$/i;
const SQ = "'";

/** The index of the parenthesis that closes the one opened just before `start`, or -1. */
function closingParen(text: string, start: number): number {
  let depth = 1;
  let quoted = false;
  for (let i = start; i < text.length; i++) {
    if (text[i] === SQ) quoted = !quoted;
    if (quoted) continue;
    if (text[i] === "(") depth++;
    if (text[i] === ")" && --depth === 0) return i;
  }
  return -1;
}

/** The text inside the parentheses after the keyword `opener` matches, and the text after them. */
function condition(text: string, opener: RegExp): { inside: string; after: string } | undefined {
  const m = opener.exec(text);
  if (!m) return undefined;
  const start = m.index + m[0].length;
  const end = closingParen(text, start);
  return end === -1 ? undefined : { inside: text.slice(start, end), after: text.slice(end + 1) };
}

/** Undefined when the statement is not a `CREATE POLICY` this reader understands. */
export function parsePolicy(stmt: string): SqlPolicy | undefined {
  const m = stmt.match(POLICY_HEAD_RE);
  if (!m) return undefined;
  const rest = m[3];
  const first = CONDITION_RE.exec(rest)?.index ?? rest.length;
  const head = rest.slice(0, first).trim();
  const to = head.match(TO_RE)?.[1];
  const conditions = rest.slice(first);
  const row = condition(conditions, /^using\s*\(/i);
  return {
    name: m[1].replaceAll('"', ""),
    table: normTable(m[2]),
    command: (head.match(COMMAND_RE)?.[1].toLowerCase() ?? "all") as PolicyCommand,
    roles: rolesOf(to),
    namesRoles: to !== undefined,
    restrictive: /\bas\s+restrictive\b/i.test(head),
    using: row?.inside,
    check: condition(row ? row.after : conditions, /^\s*with\s+check\s*\(/i)?.inside,
  };
}
