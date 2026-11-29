import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { checkMiseAquaAdvisories } from "./check-mise-aqua-advisories.js";
import { gateStatus } from "./check-security.js";

const configured = { "aqua:aquasecurity/trivy": "0.76.1" };
const truffleHog = { "aqua:trufflesecurity/trufflehog": "3.99.7" };
const hadolint = { "aqua:hadolint/hadolint": "2.15.1" };

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-aqua-advisories-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const installs = join(root, "installs");
  const runtime = {
    home: root,
    env: { MISE_INSTALLS_DIR: installs },
    platform: process.platform,
    arch: process.arch,
  };
  return { root, installs, runtime };
}

test("unqualified tool names add no Aqua advisory checks", async () => {
  assert.deepEqual(
    await checkMiseAquaAdvisories(".", {
      trivy: "0.76.1",
      trufflehog: "3.99.7",
      hadolint: "2.15.1",
    }),
    [],
  );
});

test("an unverified installation never produces a clean advisory row", async (t) => {
  const { root, installs, runtime } = fixture(t);
  if (process.platform === "win32") {
    const rows = await checkMiseAquaAdvisories(root, configured, { runtime, online: true });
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

  const missing = await checkMiseAquaAdvisories(root, configured, { runtime, online: true });
  assert.deepEqual(
    missing.map((row) => row.evidenceStatus),
    ["missing", "missing"],
  );
  assert.ok(missing.every((row) => gateStatus(row, {}) === "warn"));
  assert.ok(missing.every((row) => gateStatus(row, { failOnWarning: true }) === "fail"));

  const slot = join(installs, "aqua-aquasecurity-trivy", "0.76.1");
  mkdirSync(slot, { recursive: true });
  writeFileSync(join(slot, "trivy"), "unexpected executable", { mode: 0o755 });
  const [identity, advisories] = await checkMiseAquaAdvisories(root, configured, {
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
    const rows = await checkMiseAquaAdvisories(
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

test(
  "keeps Trivy and TruffleHog evidence separate regardless of configuration order",
  { skip: process.platform === "win32" && "Aqua observes physical installations on POSIX" },
  async (t) => {
    const { root, installs, runtime } = fixture(t);
    const slot = join(installs, "aqua-trufflesecurity-trufflehog", "3.99.7");
    mkdirSync(slot, { recursive: true });
    writeFileSync(join(slot, "trufflehog"), "unexpected executable", { mode: 0o755 });
    const fetch = t.mock.method(globalThis, "fetch", async () => {
      throw new Error("unverified installations must not query advisories");
    });
    const options = { runtime: { ...runtime, platform: "linux", arch: "x64" }, online: true };
    const rows = await checkMiseAquaAdvisories(root, { ...configured, ...truffleHog }, options);
    const reversed = await checkMiseAquaAdvisories(root, { ...truffleHog, ...configured }, options);

    assert.deepEqual(reversed, rows);
    assert.deepEqual(
      rows.map((row) => [row.name, row.status, row.evidenceStatus]),
      [
        ["mise Aqua Trivy identity", "warn", "missing"],
        ["mise Aqua Trivy advisories", "warn", "missing"],
        ["mise Aqua TruffleHog identity", "fail", "complete"],
        ["mise Aqua TruffleHog advisories", "warn", "unavailable"],
      ],
    );
    const identity = rows.find((row) => row.name === "mise Aqua TruffleHog identity");
    assert.ok(identity);
    assert.equal(identity.hasFindings, true);
    assert.deepEqual(identity.findingSources?.[0]?.evidence.reported, [
      { pattern: "trufflehog-publisher-mismatch" },
    ]);
    const advisories = rows.find((row) => row.name === "mise Aqua TruffleHog advisories");
    assert.equal(advisories?.didNotRun, true);
    assert.equal(fetch.mock.callCount(), 0);
  },
);

test("an unsupported TruffleHog platform never queries advisories", async (t) => {
  const { root, runtime } = fixture(t);
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    throw new Error("unsupported platforms must not query advisories");
  });
  const rows = await checkMiseAquaAdvisories(root, truffleHog, {
    runtime: { ...runtime, platform: "win32", arch: "x64" },
    online: true,
  });
  assert.deepEqual(
    rows.map((row) => [row.name, row.status, row.evidenceStatus]),
    [
      ["mise Aqua TruffleHog identity", "warn", "unsupported"],
      ["mise Aqua TruffleHog advisories", "warn", "unsupported"],
    ],
  );
  assert.equal(fetch.mock.callCount(), 0);
});

test(
  "Hadolint checks its own pinned slot before requesting advisories",
  { skip: process.platform === "win32" && "Aqua observes physical installations on POSIX" },
  async (t) => {
    const { root, installs, runtime } = fixture(t);
    const fetch = t.mock.method(globalThis, "fetch", async () => {
      throw new Error("Unverified Hadolint installations must not query advisories");
    });
    const options = { runtime: { ...runtime, platform: "darwin", arch: "arm64" }, online: true };
    const missing = await checkMiseAquaAdvisories(root, hadolint, options);
    assert.deepEqual(
      missing.map((row) => row.evidenceStatus),
      ["missing", "missing"],
    );

    const slot = join(installs, "aqua-hadolint-hadolint", "2.15.1");
    mkdirSync(slot, { recursive: true });
    writeFileSync(join(slot, "hadolint"), "unexpected executable", { mode: 0o755 });
    const [identity, advisories] = await checkMiseAquaAdvisories(root, hadolint, options);
    assert.equal(identity.name, "mise Aqua Hadolint identity");
    assert.equal(identity.status, "fail");
    assert.equal(identity.evidenceStatus, "complete");
    assert.equal(identity.hasFindings, true);
    assert.deepEqual(identity.findingSources?.[0]?.evidence.reported, [
      { pattern: "hadolint-publisher-mismatch" },
    ]);
    assert.equal(advisories.name, "mise Aqua Hadolint advisories");
    assert.equal(advisories.evidenceStatus, "unavailable");
    assert.equal(advisories.didNotRun, true);
    assert.equal(fetch.mock.callCount(), 0);
  },
);

test("Hadolint advisory coverage stays unverified on Windows and unknown versions", async (t) => {
  const { root, runtime } = fixture(t);
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    throw new Error("Unsupported Hadolint installations must not query advisories");
  });
  const windows = await checkMiseAquaAdvisories(root, hadolint, {
    runtime: { ...runtime, platform: "win32", arch: "x64" },
    online: true,
  });
  const floating = await checkMiseAquaAdvisories(
    root,
    { "aqua:hadolint/hadolint": "latest" },
    {
      runtime: { ...runtime, platform: "linux", arch: "arm64" },
      online: true,
    },
  );
  for (const rows of [windows, floating]) {
    assert.deepEqual(
      rows.map((row) => [row.name, row.status, row.evidenceStatus]),
      [
        ["mise Aqua Hadolint identity", "warn", "unsupported"],
        ["mise Aqua Hadolint advisories", "warn", "unsupported"],
      ],
    );
  }
  assert.equal(fetch.mock.callCount(), 0);
});
