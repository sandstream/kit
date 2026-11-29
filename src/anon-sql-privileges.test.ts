import assert from "node:assert/strict";
import { it } from "node:test";
import { analyzeAnonAccess } from "./check-anon-access.js";

const accounts = "CREATE TABLE accounts (id int, email text, phone text);";
const analyze = (...sql: string[]) =>
  analyzeAnonAccess([{ file: "migration.sql", text: sql.join("\n") }]);

it("retains the grant and evidence for the role that still has SELECT", () => {
  for (const [kept, revoked] of [
    ["PUBLIC", "anon"],
    ["anon", "PUBLIC"],
  ]) {
    const { readable } = analyze(
      accounts,
      `GRANT SELECT ON accounts TO ${kept};`,
      `GRANT SELECT ON accounts TO ${revoked};`,
      `REVOKE SELECT ON accounts FROM ${revoked};`,
    );
    assert.deepEqual(
      readable.map(({ table }) => table),
      ["accounts"],
    );
    assert.deepEqual(readable[0].evidence, {
      status: "located",
      locations: [{ file: "migration.sql", line: 2, pattern: "anon-select-grant" }],
    });
  }
});

it("keeps SELECT after revocation of its grant option", () => {
  const result = analyze(
    accounts,
    "GRANT SELECT ON accounts TO anon WITH GRANT OPTION;",
    "REVOKE GRANT OPTION FOR SELECT ON accounts FROM anon;",
  );
  assert.equal(result.readable.length, 1);
});

it("limits schema grants and revocations to their role and existing tables", () => {
  const result = analyze(
    accounts,
    "CREATE TABLE internal.hidden (email text);",
    "GRANT SELECT ON ALL TABLES IN SCHEMA public TO PUBLIC;",
    "CREATE TABLE later (email text);",
    "REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM anon;",
  );
  assert.deepEqual(
    result.readable.map(({ table }) => table),
    ["accounts"],
  );
});

it("unions column privileges and revokes only the columns and role named", () => {
  const result = analyze(
    accounts,
    "GRANT SELECT (email, phone) ON accounts TO PUBLIC;",
    "GRANT SELECT (id) ON accounts TO anon;",
    "REVOKE SELECT (email) ON accounts FROM PUBLIC;",
    "REVOKE SELECT ON accounts FROM anon;",
  );
  assert.deepEqual(result.readable[0].personalColumns, ["phone"]);
  assert.deepEqual(result.readable[0].evidence, {
    status: "located",
    locations: [{ file: "migration.sql", line: 2, pattern: "anon-column-grant" }],
  });
});

it("forgets privileges when a table is dropped and recreated", () => {
  const result = analyze(
    accounts,
    "GRANT SELECT ON accounts TO PUBLIC;",
    "DROP TABLE accounts;",
    accounts,
  );
  assert.deepEqual(result.readable, []);
});
it("tracks grants and revocations on the quoted public schema", () => {
  const grant = 'GRANT SELECT ON ALL TABLES IN SCHEMA "public" TO anon;';
  const { readable } = analyze(accounts, grant);
  assert.deepEqual(
    readable.map(({ table, personalColumns }) => [table, personalColumns]),
    [["accounts", ["email", "phone"]]],
  );
  assert.deepEqual(readable[0].evidence, {
    status: "located",
    locations: [{ file: "migration.sql", line: 2, pattern: "anon-schema-grant" }],
  });
  const revoke = 'REVOKE SELECT ON ALL TABLES IN SCHEMA "public" FROM anon;';
  assert.deepEqual(analyze(accounts, grant, revoke).readable, []);
});

it("applies a grant across schemas only to existing public tables in scope", () => {
  const { readable } = analyze(
    accounts,
    "CREATE TABLE internal.hidden (email text);",
    'GRANT SELECT ON ALL TABLES IN SCHEMA internal, "public" TO anon;',
    "CREATE TABLE later (email text);",
  );
  assert.deepEqual(
    readable.map(({ table, personalColumns }) => [table, personalColumns]),
    [["accounts", ["email", "phone"]]],
  );
  assert.deepEqual(readable[0].evidence, {
    status: "located",
    locations: [{ file: "migration.sql", line: 3, pattern: "anon-schema-grant" }],
  });
});

it("revokes an existing public table's grant only for the role in the schema-list revocation", () => {
  for (const [kept, revoked] of [
    ["PUBLIC", "anon"],
    ["anon", "PUBLIC"],
  ]) {
    const { readable } = analyze(
      accounts,
      `GRANT SELECT ON accounts TO ${kept};`,
      `GRANT SELECT ON accounts TO ${revoked};`,
      `REVOKE SELECT ON ALL TABLES IN SCHEMA "public", internal FROM ${revoked};`,
    );
    assert.deepEqual(
      readable.map(({ table }) => table),
      ["accounts"],
    );
    assert.deepEqual(readable[0].evidence, {
      status: "located",
      locations: [{ file: "migration.sql", line: 2, pattern: "anon-select-grant" }],
    });
  }
});

it("does not treat a comma inside a quoted schema name as a schema separator", () => {
  const grant = 'GRANT SELECT ON ALL TABLES IN SCHEMA "internal, public" TO anon;';
  assert.deepEqual(analyze(accounts, grant).readable, []);
  const { readable } = analyze(
    accounts,
    "GRANT SELECT ON accounts TO anon;",
    'REVOKE SELECT ON ALL TABLES IN SCHEMA "internal, public" FROM anon;',
  );
  assert.deepEqual(
    readable.map(({ table }) => table),
    ["accounts"],
  );
});
