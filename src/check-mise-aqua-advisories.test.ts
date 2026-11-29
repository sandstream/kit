import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { checkMiseAquaTrivyAdvisories } from "./check-mise-aqua-advisories.js";
import { gateStatus } from "./check-security.js";

const configured = { "aqua:aquasecurity/trivy": "0.76.1" };

test("an unconfigured Trivy release adds no checks", async () => {
  assert.deepEqual(await checkMiseAquaTrivyAdvisories(".", { trivy: "0.76.1" }), []);
});

test("an unverified installation never produces a clean advisory row", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-aqua-advisories-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const installs = join(root, "installs");
  const runtime = {
    home: root,
    env: { MISE_INSTALLS_DIR: installs },
    platform: process.platform,
    arch: process.arch,
  };
  if (process.platform === "win32") {
    const rows = await checkMiseAquaTrivyAdvisories(root, configured, { runtime, online: true });
    assert.deepEqual(
      rows.map((row) => row.evidenceStatus),
      ["unsupported", "unsupported"],
    );
    return;
  }
  if (!["darwin", "linux"].includes(process.platform) || !["arm64", "x64"].includes(process.arch)) {
    t.skip("This host has no pinned Trivy artifact");
    return;
  }

  const missing = await checkMiseAquaTrivyAdvisories(root, configured, { runtime, online: true });
  assert.deepEqual(
    missing.map((row) => row.evidenceStatus),
    ["missing", "missing"],
  );
  assert.ok(missing.every((row) => gateStatus(row, {}) === "warn"));
  assert.ok(missing.every((row) => gateStatus(row, { failOnWarning: true }) === "fail"));

  const slot = join(installs, "aqua-aquasecurity-trivy", "0.76.1");
  mkdirSync(slot, { recursive: true });
  writeFileSync(join(slot, "trivy"), "unexpected executable", { mode: 0o755 });
  const [identity, advisories] = await checkMiseAquaTrivyAdvisories(root, configured, {
    runtime,
    online: true,
  });
  assert.equal(identity.status, "fail");
  assert.equal(identity.hasFindings, true);
  assert.equal(identity.evidenceStatus, "complete");
  assert.equal(advisories.evidenceStatus, "unavailable");
  assert.equal(advisories.didNotRun, true);
});

test("a new or floating version has no trusted release reference", async () => {
  const runtime = { home: "", env: {}, platform: "linux", arch: "x64" };
  for (const version of ["latest", "0.76.2"]) {
    const rows = await checkMiseAquaTrivyAdvisories(
      ".",
      { "aqua:aquasecurity/trivy": version },
      { runtime, online: true },
    );
    assert.deepEqual(
      rows.map((row) => row.evidenceStatus),
      ["unsupported", "unsupported"],
    );
    assert.ok(rows.every((row) => row.scanIncomplete));
  }
});
