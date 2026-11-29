import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { analyzeAnonAccess, checkAnonAccess } from "./check-anon-access.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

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

it("carries each column grant through a rename and revokes by the new name", () => {
  const renamed = [
    "CREATE TABLE public.accounts (label text);",
    "CREATE TABLE internal.accounts (label text);",
    "GRANT SELECT (label) ON public.accounts TO anon;",
    "GRANT SELECT (label) ON public.accounts TO PUBLIC;",
    "GRANT SELECT (label) ON internal.accounts TO anon;",
    'ALTER TABLE "public"."accounts" RENAME COLUMN "label" TO "phone";',
  ];
  const both = analyze(...renamed);
  assert.deepEqual(
    both.readable.map(({ table, personalColumns }) => [table, personalColumns]),
    [
      ["accounts", ["phone"]],
      ["internal.accounts", []],
    ],
  );
  assert.deepEqual(both.readable[0].evidence, {
    status: "located",
    locations: [3, 4].map((line) => ({
      file: "migration.sql",
      line,
      pattern: "anon-column-grant",
    })),
  });

  const revokeAnon = "REVOKE SELECT (phone) ON public.accounts FROM anon;";
  const { readable } = analyze(...renamed, revokeAnon);
  assert.deepEqual(readable[0].personalColumns, ["phone"]);
  assert.deepEqual(readable[0].evidence, {
    status: "located",
    locations: [{ file: "migration.sql", line: 4, pattern: "anon-column-grant" }],
  });

  const revoked = analyze(
    ...renamed,
    revokeAnon,
    "REVOKE SELECT (phone) ON public.accounts FROM PUBLIC;",
  );
  assert.deepEqual(
    revoked.readable.map(({ table }) => table),
    ["internal.accounts"],
  );
});

it("uses a prior column grant as schema evidence when a migration starts after table creation", () => {
  const { readable, unresolvedColumnRenames } = analyze(
    "GRANT SELECT (contact) ON public.people TO anon;",
    "ALTER TABLE IF EXISTS public.people * RENAME contact TO contact_email;",
  );
  assert.deepEqual(readable[0].personalColumns, ["contact_email"]);
  assert.equal(unresolvedColumnRenames, undefined);
});

it("marks unresolved renames as partial and preserves a known grant finding", async (t) => {
  const sources = [
    { file: "01-grant.sql", text: `${accounts}\nGRANT SELECT (phone) ON accounts TO anon;` },
    {
      file: "02-missing.sql",
      text: "ALTER TABLE accounts RENAME COLUMN missing TO contact_email;",
    },
    { file: "03-collision.sql", text: "ALTER TABLE accounts RENAME COLUMN phone TO id;" },
  ];
  const analysis = analyzeAnonAccess(sources);
  assert.deepEqual(analysis.incomplete, []);
  assert.deepEqual(analysis.unresolvedColumnRenames, ["02-missing.sql", "03-collision.sql"]);
  assert.deepEqual(analysis.readable[0].personalColumns, ["phone"]);

  const root = mkdtempSync(join(tmpdir(), "kit-anon-column-rename-"));
  t.after(() => rmTemp(root));
  for (const { file, text } of sources) writeFileSync(join(root, file), text);
  const row = await checkAnonAccess(root);
  assert.deepEqual([row.status, row.evidenceStatus, row.scanIncomplete], ["fail", "partial", true]);
  assert.match(row.detail, /02-missing\.sql/);
  assert.match(row.detail, /03-collision\.sql/);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "01-grant.sql", line: 2, pattern: "anon-column-grant" }],
      },
    },
  ]);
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
