import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { dataIrreversible, destructiveSql, optionValues } from "./install-gate-data.js";
import { irreversibleCommand } from "./install-gate-irreversible.js";
import { decideBashGate } from "./install-gate.js";

// gate-bash passed each of these with exit 0 on main 47b4a7cf (kit-research
// ai-engineering-skills-map-vs-kit and claude-code-build-apps-tips-vs-kit); the two prisma rows
// were refused only because the npm package was inside its cooling period.
const BLOCKED: Array<[string, string]> = [
  ['psql "$DATABASE_URL" -c "DROP TABLE users"', "psql -c DROP TABLE"],
  ['psql "$DATABASE_URL" -c "TRUNCATE orders"', "psql -c TRUNCATE"],
  ['psql "$DATABASE_URL" -c "DELETE FROM users"', "psql -c DELETE without WHERE"],
  ['psql "$DATABASE_URL" -c "UPDATE users SET admin = true"', "psql -c UPDATE without WHERE"],
  ['psql "$DATABASE_URL" --command="drop schema public cascade"', "psql -c DROP SCHEMA"],
  ['psql -h db.example.com -c "SELECT 1; DROP DATABASE prod"', "psql -c DROP DATABASE"],
  ['psql -c "DROP TABLE users"', "psql -c DROP TABLE"],
  ["dropdb prod", "dropdb"],
  ["dropdb -h db.example.com prod", "dropdb"],
  ['mysql -e "DROP DATABASE prod"', "mysql -e DROP DATABASE"],
  ['mysql --host=db.example.com --execute "TRUNCATE orders"', "mysql -e TRUNCATE"],
  ['mariadb -e "DELETE FROM users"', "mariadb -e DELETE without WHERE"],
  [
    'mongosh "$MONGO_URL" --eval "db.dropDatabase()"',
    "mongosh --eval (drops or empties a collection)",
  ],
  [
    'mongosh mongodb+srv://c.example.net/app --eval "db.users.deleteMany({})"',
    "mongosh --eval (drops or empties a collection)",
  ],
  ['mongo --eval "db.users.drop()"', "mongo --eval (drops or empties a collection)"],
  ['redis-cli -u "$REDIS_URL" FLUSHALL', "redis-cli FLUSHALL"],
  ["redis-cli flushdb", "redis-cli FLUSHDB"],
  ["supabase db reset --linked", "supabase db reset --linked"],
  [
    "supabase db reset --db-url postgres://u:p@db.example.co:5432/postgres",
    "supabase db reset --db-url",
  ],
  ["npx prisma migrate reset --force", "prisma migrate reset"],
  ["npx prisma db push --force-reset --accept-data-loss", "prisma db push --force-reset"],
  ["pnpm prisma migrate reset", "prisma migrate reset"],
  ["pnpm exec prisma migrate reset --force", "prisma migrate reset"],
  ["yarn prisma db push --force-reset", "prisma db push --force-reset"],
  ["bunx prisma migrate reset", "prisma migrate reset"],
  ["rails db:drop", "rails db:drop"],
  ["bin/rails db:reset", "rails db:reset"],
  ["bundle exec rake db:drop:all", "rake db:drop:all"],
  ["rails db:drop RAILS_ENV=production", "rails db:drop"],
  ["rails db:schema:load RAILS_ENV=production", "rails db:schema:load RAILS_ENV=production"],
  ["rails db:schema:load -e staging", "rails db:schema:load RAILS_ENV=staging"],
  ["neonctl branches delete main", "neonctl branches delete"],
  ["neonctl --project-id p branch delete br-1", "neonctl branches delete"],
  ["kubectl delete namespace prod", "kubectl delete namespace"],
  ["kubectl --context prod delete ns prod", "kubectl delete namespace"],
  ["kubectl delete namespace/prod --dry-run=none", "kubectl delete namespace"],
  // the usual carriers
  ["sudo -u postgres dropdb prod", "dropdb"],
  ["sh -c 'psql -c \"DROP TABLE users\"'", "psql -c DROP TABLE"],
  ["cd app && rails db:drop", "rails db:drop"],
];

const ALLOWED = [
  // a local target: localhost, a loopback address, a unix socket
  'psql -h localhost -c "DROP TABLE users"',
  'psql postgres://u@127.0.0.1:5432/app -c "TRUNCATE orders"',
  'psql "postgresql://u@[::1]/app" -c "DELETE FROM users"',
  'psql -h /var/run/postgresql -c "DROP TABLE users"',
  'psql "host=localhost dbname=app" -c "DROP TABLE users"',
  "dropdb -h localhost app_test",
  'mysql -h 127.0.0.1 -e "DROP DATABASE test"',
  'mysql --socket=/tmp/mysql.sock -e "DROP DATABASE test"',
  'mongosh mongodb://localhost:27017/app --eval "db.dropDatabase()"',
  "redis-cli -h localhost FLUSHDB",
  "redis-cli -u redis://127.0.0.1:6379 FLUSHALL",
  "redis-cli -s /tmp/redis.sock FLUSHALL",
  "supabase db reset",
  "supabase db reset --db-url postgres://postgres:postgres@127.0.0.1:54322/postgres",
  // sqlite3's database is always a file on this machine
  'sqlite3 dev.db "DROP TABLE users"',
  // reads and narrow writes
  'psql "$DATABASE_URL" -c "DELETE FROM users WHERE id = 1"',
  'psql "$DATABASE_URL" -c "UPDATE users SET admin = false WHERE id = 1"',
  'psql "$DATABASE_URL" -c "SELECT count(*) FROM users"',
  'psql "$DATABASE_URL" -f migrations/001.sql',
  'mongosh "$MONGO_URL" --eval "db.users.find()"',
  'mongosh "$MONGO_URL" --eval "db.users.deleteMany({ old: true })"',
  "redis-cli GET key",
  "npx prisma migrate dev",
  "npx prisma db push",
  "prisma migrate deploy",
  "rails db:drop RAILS_ENV=development",
  "rails db:reset -e test",
  "rails db:schema:load",
  "rails db:migrate",
  "neonctl branches list",
  "neonctl branches create --name preview",
  "kubectl get namespace prod",
  "kubectl delete pod web-1",
  "kubectl delete namespace prod --dry-run=client",
  "kubectl delete ns prod --dry-run=server",
  'echo "DROP TABLE users"',
  "grep -rn 'redis-cli FLUSHALL' docs",
];

describe("install gate: data deletions", () => {
  for (const [command, named] of BLOCKED) {
    it(`refuses: ${command}`, () => {
      assert.deepEqual(irreversibleCommand(command), { kind: "data deletion", named });
    });
  }

  for (const command of ALLOWED) {
    it(`allows: ${JSON.stringify(command)}`, () => {
      assert.equal(irreversibleCommand(command), null);
    });
  }
});

describe("install gate data: helpers", () => {
  it("reads destructive SQL statement by statement", () => {
    assert.equal(destructiveSql("select 1"), null);
    assert.equal(destructiveSql("drop   table\nusers"), "DROP TABLE");
    assert.equal(
      destructiveSql("DELETE FROM a WHERE x = 1; DELETE FROM b"),
      "DELETE without WHERE",
    );
    assert.equal(destructiveSql("UPDATE a SET b = 1 WHERE c = 2"), null);
  });

  it("treats an always-true WHERE as no WHERE (variants that passed before)", () => {
    for (const sql of [
      "DELETE FROM users WHERE 1=1",
      "DELETE FROM users WHERE true",
      "DELETE FROM users WHERE ( 1 = 1 )",
      "delete from users where 'a' = 'a'",
      "UPDATE users SET admin = true WHERE TRUE",
      "UPDATE users SET admin = true WHERE NOT FALSE",
      "DELETE FROM users WHERE 1",
    ])
      assert.match(destructiveSql(sql) ?? "", /without WHERE/, sql);
    for (const sql of [
      "DELETE FROM users WHERE 1=2",
      "DELETE FROM users WHERE id = 1",
      "UPDATE users SET admin = true WHERE id = 10",
      "DELETE FROM users WHERE name = 'a'",
    ])
      assert.equal(destructiveSql(sql), null, sql);
  });

  it("reads option values in their four spellings", () => {
    assert.deepEqual(optionValues(["-h", "a", "-hb", "--host=c", "--host", "d"], "-h", "--host"), [
      "a",
      "b",
      "c",
      "d",
    ]);
    assert.deepEqual(optionValues(["--host"], "", "--host"), [""]);
  });

  it("reads only the data CLIs it names", () => {
    assert.equal(dataIrreversible("sqlite3", ["dev.db", "DROP TABLE users"]), null);
    assert.equal(dataIrreversible("bundle", ["install"]), null);
  });

  it("an unparsable or hostless URL is not local", () => {
    assert.ok(dataIrreversible("psql", ["postgres:///app", "-c", "DROP TABLE users"]));
    assert.ok(dataIrreversible("mongosh", ["mongodb://a:1,b:2/x", "--eval", "db.x.drop()"]));
  });

  it("refuses in the gate itself and sends the person, before any registry request", async () => {
    const verdict = await decideBashGate("npx prisma migrate reset --force");
    assert.equal(verdict.block, true);
    assert.equal(verdict.refusal, "data deletion");
    assert.match(verdict.reason, /^cannot be undone: data deletion \(prisma migrate reset\)/);
    assert.match(verdict.reason, /Ask the person to run it themselves/);
    assert.deepEqual(verdict.checked, []);
  });
});
