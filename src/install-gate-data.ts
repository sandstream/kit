/**
 * Data deletions: commands that drop, empty or reset a database, delete a database branch or a
 * Kubernetes namespace. In the same class as `aws s3 rb` (`install-gate-cloud`): the data comes
 * back only from a backup, and kit cannot see whether one exists.
 *
 * `gate-bash` passed each of these with exit 0 on main 47b4a7cf (kit-research
 * `ai-engineering-skills-map-vs-kit` and `claude-code-build-apps-tips-vs-kit`). Read from the
 * command text only, with no connection made:
 *
 * - inline SQL that drops a table, database or schema, truncates, or runs `DELETE` or `UPDATE`
 *   without `WHERE` or with an always-true one (`WHERE 1=1`), given to `psql -c|--command` or `mysql|mariadb -e|--execute`;
 * - `mongosh|mongo --eval` with `dropDatabase()`, `.drop()`, `deleteMany({})` or `remove({})`;
 * - `dropdb`, `redis-cli FLUSHALL|FLUSHDB`;
 * - `supabase db reset --linked`, or with `--db-url` to a host that is not this machine;
 * - `prisma migrate reset` and `prisma db push --force-reset`, also under npx, pnpm, bunx, yarn;
 * - `rails|rake db:drop`, `db:reset`, `db:purge`, and `db:schema:load` in a named environment
 *   other than development or test;
 * - `neonctl branches delete`, `kubectl delete namespace|ns`.
 *
 * The exception is a local target: a connection URL or host option naming `localhost`,
 * `127.0.0.1` or `::1`, or a unix socket. A client given no host at all is NOT local: `PGHOST`,
 * `MYSQL_HOST`, a `DATABASE_URL` or a client config file may point it anywhere, and the gate cannot
 * read them, so it fails closed. An expansion (`"$DATABASE_URL"`) is never local for the same
 * reason. `prisma` reads its URL from the schema and `.env`, and `kubectl` and `neonctl` from their
 * own config, so those are refused wherever they point.
 *
 * Allowed on purpose: `sqlite3`, whose database is always a file on this machine; `supabase db
 * reset` without `--linked`, which resets the local stack; `rails db:drop RAILS_ENV=development`;
 * reads (`SELECT`, `DELETE … WHERE`, `kubectl get`), and `kubectl delete --dry-run=client|server`.
 * Not covered: SQL from a file or stdin (`psql -f`, `< drop.sql`, `echo … | psql`), a `RAILS_ENV`
 * set before the command (the words are read after shell assignments), `gcloud sql` and `az`
 * deletions, ORMs other than Prisma, and `kubectl delete` of other kinds.
 */
import { bin } from "./install-gate-hooks.js";
import type { Irreversible } from "./install-gate-irreversible.js";

const DATA = "data deletion";
const UNKNOWN = "";
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const LOCAL_ENVS = new Set(["development", "test"]);

type Reader = (args: string[]) => Irreversible | null;

const hit = (named: string): Irreversible => ({ kind: DATA, named });

/** Values of `-h x`, `-hx`, `--host x` and `--host=x`; `short` may be empty. */
export function optionValues(args: string[], short: string, long: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === short || a === long) values.push(args[++i] ?? UNKNOWN);
    else if (a.startsWith(`${long}=`)) values.push(a.slice(long.length + 1));
    else if (short && a.startsWith(short) && !a.startsWith("--"))
      values.push(a.slice(short.length));
  }
  return values;
}

/** The host a connection URL names. No host means the client's default, which env may set. */
function urlHost(text: string): string {
  try {
    const url = new URL(text);
    return url.hostname || url.searchParams.get("host") || UNKNOWN;
  } catch {
    return UNKNOWN; // a multi-host or unparsable URL is not read as local
  }
}

/** Hosts named in URLs, `host=` connection strings and expansions anywhere in the arguments. */
function wordTargets(args: string[]): string[] {
  return args.flatMap((a) => {
    if (a.includes("://")) return [urlHost(a)];
    if (a.startsWith("$")) return [UNKNOWN]; // an expansion may point anywhere
    const conninfo = /(?:^|\s)host=(\S+)/.exec(a);
    return conninfo ? [conninfo[1]!] : [];
  });
}

/** Local only when at least one target is named and every one is this machine or a socket. */
function isLocal(targets: string[]): boolean {
  const local = (h: string) => LOCAL_HOSTS.has(h.toLowerCase()) || h.startsWith("/");
  return targets.length > 0 && targets.every(local);
}

/**
 * A `WHERE` whose whole condition is a literal that holds for every row (`1=1`, `true`, `'a'='a'`,
 * `1`, `NOT FALSE`) filters nothing; P2Patch-style variant testing (kit-research
 * `p2patch-variant-repair-vs-kit`) found `DELETE … WHERE 1=1` passing the rule for `DELETE` without
 * `WHERE`. A condition that only happens to match every row (`id IS NOT NULL`) cannot be decided
 * from the text and passes.
 */
const ALWAYS_TRUE = /^\(?\s*(?:TRUE|1|NOT\s+FALSE|(\d+|'[^']*')\s*=\s*\1)\s*\)?$/i;

function filtersRows(statement: string): boolean {
  const condition = /\bWHERE\b(.*)$/i.exec(statement)?.[1]?.trim();
  return condition !== undefined && !ALWAYS_TRUE.test(condition);
}

/** The first destructive statement in `sql`, as the refusal names it, or null. */
export function destructiveSql(sql: string): string | null {
  for (const statement of sql.split(";")) {
    const s = statement.replace(/\s+/g, " ").trim();
    const drop = /\bDROP (TABLE|DATABASE|SCHEMA)\b/i.exec(s);
    if (drop) return `DROP ${drop[1]!.toUpperCase()}`;
    if (/\bTRUNCATE\b/i.test(s)) return "TRUNCATE";
    const where = filtersRows(s);
    if (/\bDELETE FROM\b/i.test(s) && !where) return "DELETE without WHERE";
    if (/\bUPDATE \S+ SET\b/i.test(s) && !where) return "UPDATE without WHERE";
  }
  return null;
}

/** A SQL client: its inline statements, then its target. */
function sqlClient(head: string, option: string, long: string, hostShort: string): Reader {
  return (args) => {
    const what = optionValues(args, option, long).map(destructiveSql).find(Boolean);
    if (!what) return null;
    const sockets = optionValues(args, "-S", "--socket").map(() => "/");
    const hosts = optionValues(args, hostShort, "--host");
    const targets = [...hosts, ...(head === "psql" ? [] : sockets), ...wordTargets(args)];
    return isLocal(targets) ? null : hit(`${head} ${option} ${what}`);
  };
}

// A word's trailing `)` and `}` are read as shell grouping and stripped (`segmentWords`), so what
// closes the last call is optional: `deleteMany({})` arrives as `deleteMany({`.
const MONGO_DESTRUCTIVE =
  /\.dropDatabase\s*\(|\.drop\s*\(\s*(\)|$)|\.(deleteMany|remove)\s*\(\s*\{\s*(\}\s*(\)|$)|$)/;

function mongo(head: string): Reader {
  return (args) => {
    const evals = optionValues(args, "", "--eval");
    if (!evals.some((js) => MONGO_DESTRUCTIVE.test(js))) return null;
    const targets = [...optionValues(args, "", "--host"), ...wordTargets(args)];
    return isLocal(targets) ? null : hit(`${head} --eval (drops or empties a collection)`);
  };
}

function dropdb(args: string[]): Irreversible | null {
  const targets = [...optionValues(args, "-h", "--host"), ...wordTargets(args)];
  return isLocal(targets) ? null : hit("dropdb");
}

function redisCli(args: string[]): Irreversible | null {
  const flush = args.find((a) => /^flush(all|db)$/i.test(a));
  if (!flush) return null;
  const sockets = optionValues(args, "-s", "--socket").map(() => "/");
  const targets = [...optionValues(args, "-h", "--host"), ...sockets, ...wordTargets(args)];
  return isLocal(targets) ? null : hit(`redis-cli ${flush.toUpperCase()}`);
}

const words = (args: string[]) => args.filter((a) => !a.startsWith("-"));

/** `w[i] w[i+1]` appears in order among the non-option words. */
function hasPair(args: string[], first: Set<string>, second: string): boolean {
  const w = words(args);
  return w.some((word, i) => first.has(word) && w[i + 1] === second);
}

function supabase(args: string[]): Irreversible | null {
  if (!hasPair(args, new Set(["db"]), "reset")) return null;
  if (args.includes("--linked")) return hit("supabase db reset --linked");
  const urls = optionValues(args, "", "--db-url");
  const remote = urls.length > 0 && !isLocal(urls.map(urlHost));
  return remote ? hit("supabase db reset --db-url") : null;
}

function prisma(args: string[]): Irreversible | null {
  if (hasPair(args, new Set(["migrate"]), "reset")) return hit("prisma migrate reset");
  const forceReset = args.includes("--force-reset");
  return forceReset && hasPair(args, new Set(["db"]), "push")
    ? hit("prisma db push --force-reset")
    : null;
}

/** The Rails environment named in the arguments, or undefined when none is. */
function railsEnv(args: string[]): string | undefined {
  const assigned = args.find((a) => a.startsWith("RAILS_ENV="))?.slice("RAILS_ENV=".length);
  return assigned ?? optionValues(args, "-e", "--environment").pop();
}

function rails(head: string): Reader {
  return (args) => {
    const env = railsEnv(args);
    if (env !== undefined && LOCAL_ENVS.has(env)) return null;
    const drop = args.find((a) => /^db:(drop|reset|purge)(:|$)/.test(a));
    if (drop) return hit(`${head} ${drop}`);
    const load = args.find((a) => a === "db:schema:load");
    return load && env !== undefined ? hit(`${head} db:schema:load RAILS_ENV=${env}`) : null;
  };
}

function neonctl(args: string[]): Irreversible | null {
  return hasPair(args, new Set(["branches", "branch"]), "delete")
    ? hit("neonctl branches delete")
    : null;
}

const NAMESPACE = /^(namespaces?|ns)(\/|$)/;

function kubectl(args: string[]): Irreversible | null {
  const w = words(args);
  const k = w.indexOf("delete");
  if (k < 0 || !NAMESPACE.test(w[k + 1] ?? "")) return null;
  const dryRun = optionValues(args, "", "--dry-run").some((v) => v !== "none");
  return dryRun ? null : hit("kubectl delete namespace");
}

/** `bundle exec rails db:drop`: read the command bundler runs. */
function bundle(args: string[]): Irreversible | null {
  return args[0] === "exec" ? dataIrreversible(bin(args[1] ?? ""), args.slice(2)) : null;
}

const READERS = new Map<string, Reader>([
  ["psql", sqlClient("psql", "-c", "--command", "-h")],
  ["mysql", sqlClient("mysql", "-e", "--execute", "-h")],
  ["mariadb", sqlClient("mariadb", "-e", "--execute", "-h")],
  ["mongosh", mongo("mongosh")],
  ["mongo", mongo("mongo")],
  ["dropdb", dropdb],
  ["redis-cli", redisCli],
  ["supabase", supabase],
  ["prisma", prisma],
  ["rails", rails("rails")],
  ["rake", rails("rake")],
  ["neonctl", neonctl],
  ["neon", neonctl],
  ["kubectl", kubectl],
  ["bundle", bundle],
]);

/** The data CLIs this module reads; `install-gate-irreversible` routes their words here. */
export const DATA_CLIS = new Set(READERS.keys());

/** The data command in `head args` that cannot be undone, or null. */
export function dataIrreversible(head: string, args: string[]): Irreversible | null {
  return READERS.get(head)?.(args) ?? null;
}
