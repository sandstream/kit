/**
 * The one place production code loads `node:sqlite`, on first use rather than at import.
 *
 * On Node 22 loading `node:sqlite` prints "ExperimentalWarning: SQLite is an experimental
 * feature" to stderr. A static `import { DatabaseSync } from "node:sqlite"` anywhere in the
 * CLI's static import graph printed it on every kit call, each PreToolUse gate included
 * (kit-research#233, E1). Production code imports the type only and opens databases here;
 * `src/sqlite-lazy-load.test.ts` fails on any other value import.
 *
 * A gate that allows opens no database. A gate that refuses does: the refusal writes an audit
 * row under the audit write lock, and that lock is a SQLite file (`sqlite-mutex.ts`). So the
 * load also drops that one warning, and only it: kit uses SQLite on purpose, the warning tells
 * the person reading a refusal nothing, and every other warning still prints.
 */
import { createRequire } from "node:module";
import type { DatabaseSync } from "node:sqlite";

const load = createRequire(import.meta.url);

/** True for Node's "SQLite is an experimental feature" ExperimentalWarning, and nothing else. */
function sqliteExperimental(warning: unknown, typeOrOptions: unknown): boolean {
  const type =
    typeof typeOrOptions === "string"
      ? typeOrOptions
      : (typeOrOptions as { type?: unknown } | undefined)?.type;
  const name = warning instanceof Error ? warning.name : type;
  const message = warning instanceof Error ? warning.message : String(warning);
  return name === "ExperimentalWarning" && message.startsWith("SQLite is an experimental feature");
}

/** `require("node:sqlite")`, with its experimental warning dropped while it loads. */
function loadSqlite(): typeof import("node:sqlite") {
  const emit = process.emitWarning;
  process.emitWarning = function (warning: unknown, ...rest: unknown[]) {
    if (sqliteExperimental(warning, rest[0])) return;
    return Reflect.apply(emit, process, [warning, ...rest]) as void;
  } as typeof process.emitWarning;
  try {
    return load("node:sqlite") as typeof import("node:sqlite");
  } finally {
    process.emitWarning = emit;
  }
}

/** Lowest Node 22 build verified to ship SQLite with FTS5 enabled (docs/MODULES_BASELINE.md). */
export const FTS5_MIN_NODE = "22.16.0";

/** Probe whether the current Node runtime's `node:sqlite` includes the FTS5 virtual-table module. */
export function hasSqliteFts5(): boolean {
  let db: DatabaseSync | undefined;
  try {
    db = openSqlite(":memory:");
    db.exec("CREATE VIRTUAL TABLE _kit_fts5_probe USING fts5(x)");
    return true;
  } catch {
    return false;
  } finally {
    db?.close();
  }
}

/** Execute schema SQL that uses FTS5, rewriting a missing-FTS5 error into an actionable message. */
export function execFts5Sql(db: DatabaseSync, sql: string): void {
  try {
    db.exec(sql);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/no such module:\s*fts5/i.test(msg)) {
      throw new Error(
        `SQLite FTS5 is unavailable in Node ${process.version}. kit memory requires a Node build with FTS5 enabled (verified from Node >=${FTS5_MIN_NODE}).`,
        { cause: err },
      );
    }
    throw err;
  }
}

/** `new DatabaseSync(path, options)`, loading `node:sqlite` the first time it is called. */
export function openSqlite(
  path: ConstructorParameters<typeof DatabaseSync>[0],
  options?: ConstructorParameters<typeof DatabaseSync>[1],
): DatabaseSync {
  const sqlite = loadSqlite();
  // An explicit `undefined` options argument is refused ("must be an object"): pass it only if set.
  return options === undefined
    ? new sqlite.DatabaseSync(path)
    : new sqlite.DatabaseSync(path, options);
}
