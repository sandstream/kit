import assert from "node:assert/strict";
import { mkdir, mkdtemp, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { sameSbom, sbomSnapshot } from "./scan-sbom-source.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("verifies a regular file and detects a changed or unavailable SBOM", async () => {
  const root = await mkdtemp(join(tmpdir(), "kit-sbom-snapshot-"));
  try {
    const file = join(root, "bom.json");
    assert.equal(await sbomSnapshot(file), undefined);
    await mkdir(join(root, "directory"));
    assert.equal(await sbomSnapshot(join(root, "directory")), undefined);
    await writeFile(file, "{}");
    const before = await sbomSnapshot(file);
    assert.ok(before);
    assert.equal(sameSbom(before, await sbomSnapshot(file)), true);
    await writeFile(file, "changed data");
    assert.equal(sameSbom(before, await sbomSnapshot(file)), false);
    const changed = await sbomSnapshot(file);
    assert.ok(changed);
    const replacement = join(root, "replacement.json");
    await writeFile(replacement, "changed data");
    await rename(replacement, file);
    assert.equal(sameSbom(changed, await sbomSnapshot(file)), false);
  } finally {
    rmTemp(root);
  }
});
