import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkDeviceIdOverride } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("reports the override variable without the device ID or store location", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-device-evidence-"));
  const store = join(root, "memory.db");
  const deviceId = "test-fixture-device";
  const keys = ["KIT_DEVICE_ID", "KIT_MEMORY_DB"] as const;
  const original = keys.map((key) => process.env[key]);
  t.after(() => {
    for (const [index, key] of keys.entries()) {
      const value = original[index];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmTemp(root);
  });
  writeFileSync(store, "");
  process.env.KIT_DEVICE_ID = deviceId;
  process.env.KIT_MEMORY_DB = store;

  const check = securityCheckToJson(await checkDeviceIdOverride());
  assert.equal(check.status, "warn");
  assert.equal(check.hasFindings, true);
  assert.equal(check.scanIncomplete, undefined);
  assert.deepEqual(check.findingSources, [
    {
      severity: "low",
      evidence: {
        status: "missing",
        reported: [{ pattern: "device-id-override:KIT_DEVICE_ID" }],
      },
    },
  ]);
  assert.ok(!JSON.stringify(check).includes(deviceId));
  assert.ok(!JSON.stringify(check).includes(root));

  process.env.KIT_DEVICE_ID = "invalid fixture id";
  const invalid = securityCheckToJson(await checkDeviceIdOverride());
  assert.equal(invalid.status, "skip");
  assert.equal(invalid.findingSources, undefined);

  delete process.env.KIT_DEVICE_ID;
  const absent = securityCheckToJson(await checkDeviceIdOverride());
  assert.equal(absent.status, "skip");
  assert.equal(absent.hasFindings, undefined);
});
