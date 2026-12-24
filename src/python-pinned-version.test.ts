/** The version a Python project pins, for the cooling waiver (kit-research B338). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pythonPin } from "./python-pinned-version.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { applyCooling, type CoolingDeps } from "./triage-cooling.js";

type Ctx = { after(fn: () => void): void };
function project(t: Ctx, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-python-pin-"));
  t.after(() => rmTemp(dir));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}
const toml = (name: string, ...versions: string[]) =>
  versions.map((v) => `[[package]]\nname = "${name}"\nversion = "${v}"\n`).join("\n");

describe("the version a Python project pins", () => {
  it("is read from each lockfile and from an exact requirement, names normalised", (t) => {
    const pin = (files: Record<string, string>) => pythonPin(project(t, files), "Fixture.Pkg");
    const found = (file: string) => ({ version: "1.0.0", file });
    for (const file of ["uv.lock", "poetry.lock", "pdm.lock"])
      assert.deepEqual(pin({ [file]: toml("fixture-pkg", "1.0.0") }), found(file));
    const pipfile = JSON.stringify({ default: { "fixture-pkg": { version: "==1.0.0" } } });
    assert.deepEqual(pin({ "Pipfile.lock": pipfile }), found("Pipfile.lock"));
    const lines = "other>=2\nfixture_pkg[extra]==1.0.0 ; python_version > '3.9'  # why\n";
    assert.deepEqual(pin({ "requirements-dev.txt": lines }), found("requirements-dev.txt"));
  });

  it("is unknown for a range, two versions, another package or an unreadable lock", (t) => {
    const pin = (files: Record<string, string>) => pythonPin(project(t, files), "fixture-pkg");
    assert.equal(pin({ "requirements.txt": "fixture-pkg>=1.0.0\n" }), null);
    assert.equal(pin({ "uv.lock": toml("fixture-pkg", "1.0.0", "2.0.0") }), null);
    assert.equal(pin({ "uv.lock": toml("fixture-pkg-extra", "1.0.0") }), null);
    assert.equal(pin({ "Pipfile.lock": "{" }), null);
    assert.equal(pin({}), null);
  });

  it("takes a lockfile before a requirements file", (t) => {
    const files = {
      "uv.lock": toml("fixture-pkg", "1.0.0"),
      "requirements.txt": "fixture-pkg==0.9",
    };
    assert.equal(pythonPin(project(t, files), "fixture-pkg")?.version, "1.0.0");
  });
});

describe("the cooling waiver in a Python project", () => {
  const NOW = Date.parse("2026-12-24T00:00:00Z");
  const ago = (days: number) => [
    { upload_time_iso_8601: new Date(NOW - days * 86_400_000).toISOString() },
  ];
  const events = [{ introduced: "0" }, { fixed: "1.0.1" }];
  const vuln = {
    id: "PYSEC-0001",
    affected: [{ package: { name: "fixture-pkg" }, ranges: [{ type: "ECOSYSTEM", events }] }],
  };
  const deps: CoolingDeps = {
    env: {},
    now: () => NOW,
    getJson: async () => ({ releases: { "1.0.0": ago(90), "1.0.1": ago(2) } }),
    postJson: async (_url, body) => ({
      vulns: (body as { version?: string }).version === "1.0.0" ? [vuln] : [],
    }),
    airGap: async () => ({ enabled: false, mirrors: {} }),
    locator: {
      platform: process.platform,
      execPath: join(tmpdir(), "kit-pin-no-node", "node"),
      home: join(tmpdir(), "kit-pin-no-home"),
      sitePackages: async () => [],
    },
  };
  const triage = (cwd: string) =>
    applyCooling(
      cwd,
      "pip",
      "fixture-pkg==1.0.1",
      {
        passed: true,
        output: "  . triaged 1.0.1, 2 releases\n\nHealth score: 88/100\nTRIAGE PASSED\n",
      },
      deps,
    );

  it("lets the first fix through when uv.lock pins the vulnerable version", async (t) => {
    const r = await triage(project(t, { "uv.lock": toml("fixture-pkg", "1.0.0") }));
    assert.equal(r.passed, true, r.output);
    assert.match(r.output, /cooling: waived, 1\.0\.1 fixes PYSEC-0001/);
    assert.match(r.output, /current 1\.0\.0 from uv\.lock/);
  });

  it("holds a fresh release the project already names, and a pin nobody published", async (t) => {
    const same = await triage(project(t, { "requirements.txt": "fixture-pkg==1.0.1\n" }));
    assert.equal(same.passed, false, "a requirements line must not skip the cooling period");
    const made = await triage(project(t, { "requirements.txt": "fixture-pkg==0.0.1\n" }));
    assert.equal(made.passed, false);
    assert.match(
      made.output,
      /requirements\.txt has 0\.0\.1, which the registry has never published/,
    );
  });
});
