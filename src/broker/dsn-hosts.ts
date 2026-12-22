/**
 * kit exec-broker — the hosts of database, cache, queue and mail connection strings.
 *
 * `psql 'postgres://u:p@db.other.example:5432/app'` and `redis-cli -u rediss://…` passed
 * `gate-egress` with no verified scope, where `curl https://db.other.example` was denied
 * (kit-research `chicane-agent-deception-proxy-vs-kit`; the owner's decision of 2026-12-21).
 *
 * A connection string is read wherever it stands in the command, as an `http(s)://` URL is, and
 * its host is one more target: `localhost` and `127.0.0.1` are treated as in an http URL. The
 * schemes are `postgres`, `postgresql`, `mysql`, `mariadb`, `mongodb`, `redis`, `rediss`, `amqp`,
 * `amqps`, `smtp` and `smtps`, each also with a driver suffix (`mongodb+srv`, `postgresql+asyncpg`).
 *
 * The WHATWG URL parser does not read these: a list of hosts (`h1:5432,h2:5432`) is not a URL host.
 * So the authority is split here and each host is handed to the parser as an http host:
 *   - userinfo ends at the last `@` before the path, whatever a quoted password holds (libpq takes a
 *     raw `?` or `#` there);
 *   - an IPv6 literal keeps its brackets, and `tcp(h:3306)` (Go's MySQL driver) names `h`;
 *   - PostgreSQL's `?host=` and `?hostaddr=` replace or add to the authority's hosts (libpq,
 *     "Connection URIs"). A value that is a path is a Unix socket, which is no network target.
 * A host the shell fills in later (`@$DB_HOST/`) is kept as written, so no scope entry matches it.
 *
 * Not read: a whole connection string in a variable (`psql "$DATABASE_URL"`), a client's host
 * option (`psql -h`, `mysql -h`, `redis-cli -h`), a `key=value` string (`host=db dbname=app`), a
 * service file, and the hosts an SRV record names. Pure and deterministic.
 */

const DSN =
  /(?<![a-z0-9+.-])(postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|smtps?)(?:\+[a-z0-9_-]+)?:\/\//gi;
/** Where shell text or prose ends a connection string. */
const END = /[\s"'`<>\\);]/;

/** One host of an authority, without its port, as the URL parser names it. */
function addHost(part: string, hosts: Set<string>): void {
  const word = part.replace(/^[a-z0-9]+\(/i, "");
  const raw = /^(?:\[[^\]]*\]|(?:\$\{[^}]*\}|[^:\]|&])*)/.exec(word)![0];
  if (raw === "" || raw.startsWith("/")) return;
  try {
    const name = new URL(`http://${raw}/`).hostname.toLowerCase();
    if (name) hosts.add(name);
  } catch {
    // An unread expansion is a target no scope entry matches; anything else is not a host.
    if (raw.includes("$")) hosts.add(raw.toLowerCase());
  }
}

const addHosts = (list: string, hosts: Set<string>) =>
  list.split(",").forEach((part) => addHost(part, hosts));

const afterUserinfo = (authority: string) => authority.slice(authority.lastIndexOf("@") + 1);

/** libpq's `host` and `hostaddr` parameters. */
function addPostgresParams(rest: string, hosts: Set<string>): void {
  const query = rest.indexOf("?");
  if (query < 0) return;
  const params = new URLSearchParams(rest.slice(query + 1));
  for (const name of ["host", "hostaddr"]) {
    for (const value of params.getAll(name)) {
      for (const h of value.split(",")) addHost(/:.*:/.test(h) ? `[${h}]` : h, hosts);
    }
  }
}

/**
 * The host lists of one connection string, given what follows its scheme. A quoted password may
 * hold a character that ends a string elsewhere (`"postgres://in.example:x;@off.example/db"`), so
 * the text up to the path is also read past it, to its last `@`.
 */
function hostLists(tail: string, rest: string): string[] {
  const authority = /^[^/?#]*/.exec(rest)![0];
  const upToPath = /^[^/\s]*/.exec(tail)![0];
  const far = afterUserinfo(upToPath).split(/[?#"'`<>\\);]/)[0]!;
  if (!upToPath.includes("@")) return [authority];
  return authority.includes("@") ? [afterUserinfo(authority), far] : [far];
}

/** Add the hosts of every connection string in `text` to `hosts`. */
export function addDsnHosts(text: string, hosts: Set<string>): void {
  for (const match of text.matchAll(DSN)) {
    const tail = text.slice(match.index + match[0].length);
    const end = tail.search(END);
    const rest = end < 0 ? tail : tail.slice(0, end);
    for (const list of hostLists(tail, rest)) addHosts(list, hosts);
    if (/^postgres/i.test(match[1]!)) addPostgresParams(rest, hosts);
  }
}
