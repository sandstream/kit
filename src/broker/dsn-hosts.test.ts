/**
 * Hosts of database, cache, queue and mail connection strings (`broker/dsn-hosts`; kit-research
 * `chicane-agent-deception-proxy-vs-kit`). On main before this change each of these named no
 * target, so `gate-egress` passed it. The gate itself is run in `gates.test.ts`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { extractHostsFromArgs, extractHostsFromCommand } from "./extract.js";

const DB = "db.other.example";
const CASES: Array<[string, string[]]> = [
  [`psql 'postgres://u:p@${DB}:5432/app'`, [DB]],
  [`psql "postgresql://${DB}/app" -c 'select 1'`, [DB]],
  [`mysql --uri mysql://u:p@${DB}:3306/app`, [DB]],
  [`mariadb mariadb://${DB}`, [DB]],
  [`mongosh mongodb://u:p@${DB}:27017/app?authSource=admin`, [DB]],
  [`mongosh "mongodb+srv://u:p@${DB}/app"`, [DB]],
  [`redis-cli -u redis://${DB}:6379/0`, [DB]],
  [`redis-cli -u rediss://:p@${DB}:6379`, [DB]],
  [`celery -b amqp://u:p@${DB}:5672//`, [DB]],
  [`celery -b amqps://${DB}/vhost`, [DB]],
  [`curl smtp://${DB}:587 --mail-from a`, [DB]],
  [`curl smtps://u:p@${DB}`, [DB]],
  [`DATABASE_URL=postgres://u:p@${DB}/app npx prisma migrate status`, [DB]],
  [`alembic -x url=postgresql+asyncpg://u:p@${DB}/app upgrade head`, [DB]],
  [`java -jar app.jar --url=jdbc:postgresql://${DB}:5432/app`, [DB]],
  [`migrate -database 'mysql://u:p@tcp(${DB}:3306)/app' up`, [DB]],
  ["psql POSTGRES://U@DB.Other.Example/app", [DB]],
  // several hosts, with and without ports
  [
    "psql postgres://u:p@a.example:5432,b.example:5433,c.example/app",
    ["a.example", "b.example", "c.example"],
  ],
  ["mongosh 'mongodb://a.example,b.example:27018/?replicaSet=r'", ["a.example", "b.example"]],
  ["psql postgres://a.example/x && redis-cli -u redis://b.example", ["a.example", "b.example"]],
  ["x --urls=postgres://a.example/x,redis://b.example/0", ["a.example", "b.example"]],
  // userinfo
  [`psql 'postgres://user%40corp:p%2Fw@${DB}/app'`, [DB]],
  [`psql 'postgres://api.acme.com@${DB}/app'`, [DB]],
  [`psql 'postgres://u:p@api.acme.com@${DB}/app'`, [DB]],
  [`psql 'postgres://u:p?w#x@${DB}/app'`, [DB]],
  [`psql "postgres://api.acme.com:x;@${DB}/app"`, [DB]],
  [`psql "postgres://api.acme.com:x'y@${DB}/app"`, [DB]],
  [`psql "postgres://u:<password>@${DB}:5432/app"`, [DB]],
  [`psql "postgres://u:p@api.acme.com;x@${DB}/app"`, ["api.acme.com", DB]],
  // addresses
  ["psql 'postgres://u:p@[2001:DB8::1]:5432/app'", ["[2001:db8::1]"]],
  ["psql 'postgres://[::1],[2001:db8::2]:5433/app'", ["[2001:db8::2]", "[::1]"]],
  ["redis-cli -u redis://10.0.0.5:6379", ["10.0.0.5"]],
  // libpq names the host in the query
  [`psql 'postgres:///app?host=${DB}'`, [DB]],
  [`psql 'postgres://api.acme.com/app?host=${DB}&port=5432'`, ["api.acme.com", DB]],
  ["psql 'postgres://u@/app?hostaddr=2001:db8::1'", ["[2001:db8::1]"]],
  // the shell fills it in later: a target nothing in a scope matches
  ["psql postgres://u:p@$DB_HOST:5432/app", ["$db_host"]],
  ['psql "postgres://u:p@${DB_HOST:-localhost}:5432/app"', ["${db_host:-localhost}"]],
  // trailing shell text
  [`psql postgres://${DB}|cat`, [DB]],
  [`(psql postgres://${DB})`, [DB]],
];

/** No network target: a socket, an image tag, a file, or a scheme named in prose. */
const NONE = [
  "docker run postgres:16",
  "docker compose up -d redis",
  "npm i redis mysql2 pg mongodb",
  "psql app",
  "psql postgres:///app",
  "psql 'postgres://%2Fvar%2Frun%2Fpostgresql/app'",
  "psql 'postgres:///app?host=/var/run/postgresql'",
  "sqlite3 app.db .tables",
  "sqlalchemy sqlite:///app.db",
  "grep -rn 'postgres://' src",
  "rg 'redis://|rediss://' docs",
  "git commit -m 'read postgres:// and mysql:// hosts'",
];

describe("connection string hosts", () => {
  for (const [command, expected] of CASES)
    it(command, () => assert.deepEqual(extractHostsFromCommand(command), [...expected].sort()));
  for (const command of NONE)
    it(`no target: ${command}`, () => assert.deepEqual(extractHostsFromCommand(command), []));

  it("reads a local host exactly as an http URL to it", () => {
    for (const host of ["localhost", "LOCALHOST", "127.0.0.1", "db"]) {
      assert.deepEqual(
        extractHostsFromCommand(`psql postgres://u:p@${host}:5432/app`),
        extractHostsFromCommand(`node x.js http://u:p@${host}:5432/app`),
        host,
      );
    }
  });

  it("reads the same hosts from an argv that runs without a shell", () => {
    assert.deepEqual(extractHostsFromArgs(["psql", `postgres://u:p@${DB},b.example/app`]), [
      "b.example",
      DB,
    ]);
    assert.deepEqual(extractHostsFromArgs(["psql", "postgres://[::1]:5432/app"]), ["[::1]"]);
  });
});
