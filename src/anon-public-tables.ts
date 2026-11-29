/** Read `[anon_access.public]` from .kit.toml for the anonymous database access check. */
import { resolve } from "node:path";
import { parse } from "smol-toml";
import { markTomlStringValues } from "./toml-string-source.js";

/** `[anon_access.public]`: tables a repo serves to anon on purpose, each with a reason. */
export interface PublicTables {
  reasons: Map<string, string>;
  /** Declared tables with an empty reason. They are reported and not applied. */
  noReason: string[];
  /** Verified value lines for declarations with an empty reason. */
  reasonLines: Map<string, number>;
}

function locateBlankReasons(
  content: string,
  declared: Record<string, string>,
  tables: string[],
): Map<string, number> {
  const values = new Set(tables.map((table) => declared[table]));
  const { text, marks } = markTomlStringValues(content, values, new Set(Object.values(declared)));
  const lines = new Map<string, number>();
  if (marks.size === 0) return lines;

  // Bind each mark to the effective key in the same TOML snapshot as the validated config.
  try {
    const config = parse(text) as { anon_access?: { public?: Record<string, unknown> } };
    const witnessed = config.anon_access?.public;
    if (!witnessed) return lines;
    for (const table of tables) {
      const value = Object.hasOwn(witnessed, table) ? witnessed[table] : undefined;
      const mark = typeof value === "string" ? marks.get(value) : undefined;
      if (mark && mark.value === declared[table]) lines.set(table, mark.line);
    }
  } catch {
    // Without a parse witness the caller can report the file and rule.
  }
  return lines;
}

/** `norm` turns a declared name into the form the SQL analysis uses, such as `public.t` into `t`. */
export async function loadPublicTables(
  root: string,
  norm: (table: string) => string,
): Promise<PublicTables> {
  const result: PublicTables = { reasons: new Map(), noReason: [], reasonLines: new Map() };
  let content = "";
  let declared: Record<string, string>;
  try {
    const { loadConfig } = await import("./config.js");
    const config = await loadConfig(resolve(root, ".kit.toml"), undefined, (text) => {
      content = text;
    });
    declared = config.anon_access?.public ?? {};
  } catch {
    return result; // no .kit.toml, or one that other checks already report
  }
  for (const [table, reason] of Object.entries(declared)) {
    const trimmed = reason.trim();
    if (trimmed) result.reasons.set(norm(table), trimmed);
    else result.noReason.push(table);
  }
  if (result.noReason.length)
    result.reasonLines = locateBlankReasons(content, declared, result.noReason);
  return result;
}
