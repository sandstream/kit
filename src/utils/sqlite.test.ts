import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFts5Sql, FTS5_MIN_NODE, hasSqliteFts5, openSqlite } from "./sqlite.js";

describe("openSqlite", () => {
  it("opens a database with no options, as new DatabaseSync(path) does", () => {
    const db = openSqlite(":memory:");
    try {
      assert.equal(db.prepare("SELECT 1 AS one").get()?.one, 1);
    } finally {
      db.close();
    }
  });

  it("passes options through", () => {
    const db = openSqlite(":memory:", { open: false });
    assert.equal(db.isOpen, false);
  });

  it("probes FTS5 support and rewrites missing-FTS5 errors with Node upgrade guidance", () => {
    assert.equal(typeof hasSqliteFts5(), "boolean");
    const fakeDb = {
      exec() {
        throw new Error("no such module: fts5");
      },
    } as unknown as ReturnType<typeof openSqlite>;
    assert.throws(
      () => execFts5Sql(fakeDb, "CREATE VIRTUAL TABLE x USING fts5(y)"),
      (err: unknown) => err instanceof Error && err.message.includes(`Node >=${FTS5_MIN_NODE}`),
    );
  });
});
