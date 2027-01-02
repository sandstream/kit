import assert from "node:assert/strict";
import { test } from "node:test";
import { WritePrivileges } from "./write-privileges.js";

const after = (...statements: string[]) => {
  const p = new WritePrivileges();
  p.createTable("t");
  for (const s of statements) p.apply(s, ["t"]);
  return (column: string, role = "authenticated") => p.allows("t", role, "update", column);
};

test("a new public table is writable; another schema is not", () => {
  assert.equal(after()("plan"), true);
  const p = new WritePrivileges();
  p.createTable("billing.t");
  assert.equal(p.allows("billing.t", "authenticated", "update", "plan"), false);
});

test("revoking one column changes nothing while the grant on the table stays", () => {
  assert.equal(after("revoke update (plan) on t from authenticated")("plan"), true);
});

test("revoking the table and granting the safe columns protects the rest", () => {
  const can = after(
    "revoke insert, update on table public.t from authenticated, anon",
    "grant update (name) on t to authenticated",
  );
  assert.deepEqual([can("plan"), can("name"), can("name", "anon")], [false, true, false]);
});

test("follows all tables in the schema, a grant to public, and a grant option", () => {
  const all = "revoke all on all tables in schema public from authenticated";
  assert.equal(after(all)("plan"), false);
  assert.equal(after(all, "grant all privileges on t to public")("plan"), true);
  assert.equal(after("revoke grant option for update on t from authenticated")("plan"), true);
});

test("default privileges apply to the tables created after them", () => {
  const p = new WritePrivileges();
  p.applyDefaults(
    "alter default privileges in schema public revoke update on tables from authenticated",
  );
  p.createTable("t");
  assert.equal(p.allows("t", "authenticated", "update", "plan"), false);
  assert.equal(p.allows("t", "authenticated", "insert", "plan"), true);
  p.dropTable("t");
  assert.equal(p.allows("t", "authenticated", "insert", "plan"), false);
});
