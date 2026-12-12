import assert from "node:assert/strict";
import { it } from "node:test";
import { openMemoryDb } from "./memory/db.js";
import { palList, palSyncFindings } from "./memory/pal.js";
import { saveRollout, startRollout } from "./secrets-rollout-ledger.js";
import { makeCase } from "./secrets-rollout.js";
import { patchFindings } from "./patch-findings.js";

it("keeps a rotation review through a clean rescan and separates other projects", async () => {
  const before = process.env.KIT_DEVICE_ID;
  process.env.KIT_DEVICE_ID = "rollout-fixture";
  const db = openMemoryDb(":memory:");
  try {
    const hit = {
      name: "deps",
      detail: "untrusted text",
      affected: [{ name: "lib", version: "1" }],
    };
    const findings = patchFindings([{ ...hit, category: "dependency", status: "fail" }]);
    const record = makeCase("sec", findings, []);
    const id = saveRollout(db, "example", record);
    assert.ok(id);
    assert.equal(saveRollout(db, "example", record), null);
    assert.ok(saveRollout(db, "another", record));
    assert.ok(saveRollout(db, "example", { ...record, project: "sub" }));
    palSyncFindings(db, "sec", [], { scope: "example" });
    assert.equal(await startRollout([]), null);
    const open = palList(db, { scope: "example" });
    assert.equal(open.length, 2);
    assert.deepEqual(JSON.parse(open.find((r) => r.id === id)!.detail!), record);
  } finally {
    db.close();
    if (before === undefined) delete process.env.KIT_DEVICE_ID;
    else process.env.KIT_DEVICE_ID = before;
  }
});
