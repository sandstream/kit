import assert from "node:assert/strict";
import { test } from "node:test";
import { parsePolicy } from "./policy-sql.js";

test("reads the parts of a policy, with brackets inside a string", () => {
  const p = parsePolicy(
    `CREATE POLICY "Own row" ON public.Members AS RESTRICTIVE FOR UPDATE TO anon, authenticated USING (note <> ')' AND (id = 1)) WITH CHECK (plan = 'free')`,
  );
  assert.deepEqual(p, {
    name: "Own row",
    table: "members",
    command: "update",
    roles: ["anon", "authenticated"],
    namesRoles: true,
    restrictive: true,
    using: "note <> ')' AND (id = 1)",
    check: "plan = 'free'",
  });
});

test("defaults to all commands and public, and refuses other statements", () => {
  const p = parsePolicy("create policy r on t with check (a = 'to b')");
  assert.deepEqual([p?.command, p?.roles, p?.namesRoles], ["all", ["public"], false]);
  assert.deepEqual([p?.using, p?.check], [undefined, "a = 'to b'"]);
  assert.equal(parsePolicy("drop policy r on t"), undefined);
});
