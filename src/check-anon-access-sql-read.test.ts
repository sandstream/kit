import assert from "node:assert/strict";
import fs, { mkdtempSync, truncateSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkDatabaseAccess } from "./check-anon-access.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { sameIdentity } from "./utils/same-file.js";

const GRANT = "CREATE TABLE public.content (id int, phone text);\nGRANT SELECT ON content TO anon;";

function project(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), "kit-anon-sql-read-"));
  t.after(() => rmTemp(root));
  return root;
}

async function assertGrantWithReadGap(root: string, unreadable: RegExp): Promise<void> {
  const [anon, signedIn] = await checkDatabaseAccess(root);
  assert.equal(anon.status, "fail");
  assert.equal(anon.hasFindings, true);
  assert.deepEqual(anon.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "a.sql", line: 2, pattern: "anon-select-grant" }],
      },
    },
  ]);
  assert.equal(signedIn.status, "warn");
  for (const row of [anon, signedIn]) {
    assert.equal(row.scanIncomplete, true);
    assert.equal(row.evidenceStatus, "partial");
    assert.match(row.detail, unreadable);
  }
}

it("treats valid empty, BOM and outcome-shaped SQL text as read", async (t) => {
  const root = project(t);
  writeFileSync(join(root, "a.sql"), "");
  writeFileSync(join(root, "b.sql"), "oversize");
  writeFileSync(join(root, "c.sql"), "unreadable");
  writeFileSync(join(root, "d.sql"), "\uFEFFSELECT 1;");
  for (const row of await checkDatabaseAccess(root)) {
    assert.equal(row.status, "pass");
    assert.equal(row.evidenceStatus, "complete-empty");
  }
});

it("reports invalid UTF-8 as a read gap and retains valid sibling evidence", async (t) => {
  const root = project(t);
  writeFileSync(join(root, "broken.sql"), Buffer.from([0x53, 0xc3]));
  for (const row of await checkDatabaseAccess(root)) {
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.equal(row.scanIncomplete, true);
    assert.equal(row.evidenceStatus, "unavailable");
    assert.match(row.detail, /broken\.sql could not be read/);
  }
  writeFileSync(join(root, "a.sql"), GRANT);
  await assertGrantWithReadGap(root, /broken\.sql could not be read/);
});

it("rejects a migration truncated during its read and retains valid sibling evidence", async (t) => {
  const root = project(t);
  const changed = join(root, "changed.sql");
  writeFileSync(join(root, "a.sql"), GRANT);
  writeFileSync(changed, "SELECT 1;");
  const expected = fs.statSync(changed, { bigint: true });
  const read = fs.readSync;
  let truncated = false;
  const spy = t.mock.method(
    fs,
    "readSync",
    (fd: number, buffer: Buffer, offset: number, length: number, position: number | null) => {
      if (!truncated && sameIdentity(expected, fs.fstatSync(fd, { bigint: true }))) {
        truncateSync(changed, 0);
        truncated = true;
      }
      return read(fd, buffer, offset, length, position);
    },
  );
  syncBuiltinESMExports();
  try {
    await assertGrantWithReadGap(root, /changed\.sql could not be read/);
    assert.equal(truncated, true);
  } finally {
    spy.mock.restore();
    syncBuiltinESMExports();
  }
});
