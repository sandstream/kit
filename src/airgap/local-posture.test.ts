import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { localAirGapRefusal } from "./local-posture.js";

function project(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), "kit-airgap-posture-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

it("accepts a missing or disabled local policy unless air gap is inherited or set by env", (t) => {
  const root = project(t);
  assert.equal(localAirGapRefusal(root, {}), undefined);
  writeFileSync(join(root, ".kit.toml"), "[air_gap]\nenabled = false\n");
  assert.equal(localAirGapRefusal(root, {}), undefined);
  assert.match(localAirGapRefusal(root, { KIT_AIRGAP: " YES " }) ?? "", /air-gap mode/);
  assert.match(localAirGapRefusal(root, {}, true) ?? "", /air-gap mode/);
});

it("refuses a configured air gap even with a registry mirror or a false env setting", (t) => {
  const root = project(t);
  writeFileSync(
    join(root, ".kit.toml"),
    '[air_gap]\nenabled = true\nnpm_registry = "https://registry.example.test"\n',
  );
  assert.match(localAirGapRefusal(root, { KIT_AIRGAP: "0" }) ?? "", /air-gap mode/);
});

it("refuses unreadable or malformed posture without quoting project text", (t) => {
  const root = project(t);
  const path = join(root, ".kit.toml");
  for (const source of [
    "invalid content\n",
    '[air_gap]\nenabled = "private-text"\n',
    "air_gap = 2026-11-27\n",
  ]) {
    writeFileSync(path, source);
    assert.equal(localAirGapRefusal(root, {}), "Could not verify the local air-gap setting.");
  }
  rmSync(path);
  mkdirSync(path);
  assert.equal(localAirGapRefusal(root, {}), "Could not verify the local air-gap setting.");
});
