import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { areaPath, gatherConsultation } from "./consult.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

describe("gatherConsultation", () => {
  let root = "";
  const savedDb = process.env.KIT_MEMORY_DB;

  before(() => {
    root = mkdtempSync(join(tmpdir(), "kit-consult-"));
    mkdirSync(join(root, "contracts"));
    mkdirSync(join(root, "src", "memory"), { recursive: true });
    mkdirSync(join(root, "docs", "adr"), { recursive: true });
    const areas = [
      {
        id: 1,
        key: "keys",
        name: "Keys",
        adrs: [],
        owner: "person",
        prefix: ["src/secrets"],
        exact: [],
      },
      {
        id: 2,
        key: "memory",
        name: "Memory",
        adrs: [],
        owner: "person",
        prefix: ["src/memory/"],
        exact: [],
      },
    ];
    writeFileSync(join(root, "contracts", "areas.json"), JSON.stringify({ areas }));
    writeFileSync(join(root, "src", "secrets.ts"), "export {};\n");
    writeFileSync(join(root, "src", "memory", "pal.ts"), "export {};\n");
    writeFileSync(
      join(root, "docs", "adr", "0008-x.md"),
      "---\nid: ADR-0008\ntitle: X\nstatus: accepted\nowner: keys\n---\n",
    );
    process.env.KIT_MEMORY_DB = join(root, "no-ledger.db");
  });

  after(() => {
    if (savedDb === undefined) delete process.env.KIT_MEMORY_DB;
    else process.env.KIT_MEMORY_DB = savedDb;
    rmTemp(root);
  });

  it("answers from the repository, and reports a ledger it could not read without creating one", () => {
    const answer = gatherConsultation(root, { path: join(root, "src", "secrets.ts") });
    assert.ok(!("error" in answer));
    assert.equal(answer.path, "src/secrets.ts");
    assert.equal(answer.area.key, "keys");
    assert.deepEqual(answer.files, ["src/secrets.ts"]);
    assert.deepEqual(
      answer.adrs.map((adr) => adr.id),
      ["ADR-0008"],
    );
    assert.equal(answer.openItems, null);
    assert.ok(!readdirSync(root).includes("no-ledger.db"), "a read never creates the ledger");
  });

  it("refuses a repository without an area list", () => {
    const bare = mkdtempSync(join(tmpdir(), "kit-consult-bare-"));
    try {
      assert.deepEqual(gatherConsultation(bare, { area: "keys" }), {
        error: "this repository has no contracts/areas.json",
      });
    } finally {
      rmTemp(bare);
    }
  });

  it("writes a path as the area list does", () => {
    assert.equal(areaPath(root, join(root, "src", "memory", "pal.ts")), "src/memory/pal.ts");
    assert.equal(areaPath(root, "src/memory/pal.ts"), "src/memory/pal.ts");
  });
});
