/** The `customer-writable plan columns` row: a policy that lets a customer set their own plan. */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { checkDatabaseAccess } from "./check-anon-access.js";
import { analyzePlanWrites, PLAN_WRITE_CHECK } from "./check-plan-write.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const ORGS =
  "create table organizations (id uuid primary key, name text, subscription_plan text default 'a,b');";
const ADMIN =
  "create policy own_org on organizations for update using (id = my_org() and is_org_admin());";
const found = (...statements: string[]) =>
  analyzePlanWrites([{ file: "m.sql", text: statements.join("\n") }]).map(
    (f) => `${f.table}.${f.columns.join("+")} ${f.policy}:${f.location.line}`,
  );
const HIT = ["organizations.subscription_plan own_org:2"];

const guard = (body: string, events = "insert or update") =>
  `create function guard() returns trigger language plpgsql as $$ begin ${body} return new; end; $$;
   create trigger g before ${events} on organizations for each row execute function guard();`;
const RAISE =
  "if new.subscription_plan is distinct from old.subscription_plan then raise exception 'no'; end if;";

describe("analyzePlanWrites", () => {
  it("lists a customer admin's update policy on a table that holds the plan", () => {
    assert.deepEqual(found(ORGS, ADMIN), HIT);
  });

  it("lists a policy meant for the system that is open to everyone", () => {
    const subs = "create table user_subscriptions (user_id uuid, tier text);";
    const open = "create policy sys on user_subscriptions for update using (true);";
    assert.deepEqual(found(subs, open), ["user_subscriptions.tier sys:2"]);
  });

  it("does not list a policy for the service role or a superadmin", () => {
    const named = ORGS + "\ncreate policy p on organizations for all to service_role using (true);";
    assert.deepEqual(found(named), []);
    for (const condition of [
      "auth.role() = 'service_role'",
      "(is_superadmin())",
      "((is_superadmin()) and (true))",
      "exists (select 1 from roles where role = 'super_admin' or role = 'x')",
      "false",
    ])
      assert.deepEqual(
        found(ORGS, `create policy p on organizations for all using (${condition});`),
        [],
        condition,
      );
  });

  it("lists a superadmin policy that also lets the owner in", () => {
    const either =
      "create policy own_org on organizations for update using (is_superadmin() or (owner = auth.uid()));";
    assert.deepEqual(found(ORGS, either), HIT);
  });

  it("does not list a read, a dropped policy, or one whose check names the column", () => {
    assert.deepEqual(found(ORGS, "create policy r on organizations for select using (true);"), []);
    assert.deepEqual(found(ORGS, ADMIN, "drop policy own_org on organizations;"), []);
    const pinned = `create policy p on organizations for insert with check (owner = auth.uid() and subscription_plan = 'free');`;
    assert.deepEqual(found(ORGS, pinned), []);
    const altered =
      "alter policy own_org on organizations with check (subscription_plan = 'free');";
    assert.deepEqual(found(ORGS, ADMIN, altered), []);
  });
});

describe("analyzePlanWrites: what protects a column", () => {
  it("accepts a BEFORE trigger that refuses or restores the column", () => {
    assert.deepEqual(found(ORGS, ADMIN, guard(RAISE)), []);
    assert.deepEqual(
      found(ORGS, ADMIN, guard("new.subscription_plan := old.subscription_plan;")),
      [],
    );
  });

  it("does not accept a trigger that only compares, never fires, or was dropped", () => {
    const compares =
      "if new.subscription_plan = old.subscription_plan then new.name := 'x'; end if;";
    assert.deepEqual(found(ORGS, ADMIN, guard(compares)), HIT);
    assert.deepEqual(found(ORGS, ADMIN, guard(RAISE, "insert")), HIT);
    assert.deepEqual(found(ORGS, ADMIN, guard(RAISE, "update of name")), HIT);
    assert.deepEqual(found(ORGS, ADMIN, guard(RAISE), "drop trigger g on organizations;"), HIT);
    assert.deepEqual(found(ORGS, ADMIN, guard("raise exception 'other';")), HIT);
  });

  it("accepts column grants, and not a revoke of the one column", () => {
    const table = "revoke insert, update on organizations from authenticated, anon;";
    const safe = "grant update (name) on organizations to authenticated;";
    assert.deepEqual(found(ORGS, ADMIN, table, safe), []);
    const one = "revoke update (subscription_plan) on organizations from authenticated, anon;";
    assert.deepEqual(found(ORGS, ADMIN, one), HIT);
  });

  it("accepts a restrictive policy that closes the write", () => {
    const closed =
      "create policy c on organizations as restrictive for update using (is_superadmin());";
    assert.deepEqual(found(ORGS, ADMIN, closed), []);
  });

  it("leaves names that mean something else on other tables", () => {
    const songs =
      "create table songs (id int, is_premium boolean, credits text, purchased_at date);";
    assert.deepEqual(found(songs, "create policy p on songs for update using (true);"), []);
  });
});

describe("checkDatabaseAccess: the plan row", () => {
  const row = async (files: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-plan-write-"));
    try {
      mkdirSync(join(dir, "supabase"));
      for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
      return (await checkDatabaseAccess(dir)).find((r) => r.name === PLAN_WRITE_CHECK);
    } finally {
      await rmTemp(dir);
    }
  };
  const config = { "supabase/config.toml": "" };

  it("warns with the table, the column, the policy and its place", async () => {
    const r = await row({ ...config, "m.sql": `${ORGS}\n${ADMIN}` });
    assert.deepEqual([r?.status, r?.severity, r?.hasFindings], ["warn", "medium", true]);
    assert.match(
      r?.detail ?? "",
      /organizations \(subscription_plan\) through policy "own_org" at m\.sql:2/,
    );
  });

  it("passes without a finding, and is absent outside Supabase", async () => {
    assert.equal((await row({ ...config, "m.sql": ORGS }))?.status, "pass");
    assert.equal(await row({ "m.sql": `${ORGS}\n${ADMIN}` }), undefined);
  });

  it("does not pass when a file could not be read to its end", async () => {
    const r = await row({ ...config, "m.sql": `${ORGS}\nselect 'open` });
    assert.deepEqual([r?.status, r?.scanIncomplete], ["warn", true]);
  });
});
