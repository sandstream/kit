import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";

import { hasConfiguredMisePipxTools, inventoryMisePipxTools } from "./check-mise-pipx-inventory.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import type { ToolConfig } from "./config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

type Roots = Parameters<typeof inventoryMisePipxTools>[1];

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-mise-python-")));
  t.after(() => rmTemp(root));
  const installs = join(root, "installs");
  const roots: Roots = { home: join(root, "home"), env: { MISE_INSTALLS_DIR: installs } };
  return { root, installs, roots };
}

function distMetadata(name: string, version: string): string {
  return `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n\nFixture description.\n`;
}

function install(
  installs: string,
  name: string,
  version: string,
  options: { pipx?: boolean; metadata?: string | Buffer; skipMarker?: boolean } = {},
) {
  const slot = join(installs, "pipx-" + name, version);
  const env = options.pipx ? join(slot, "venvs", name) : join(slot, name);
  const metadata = join(
    env,
    "lib",
    "python3.12",
    "site-packages",
    `${name.replaceAll("-", "_")}-${version}.dist-info`,
    "METADATA",
  );
  mkdirSync(dirname(metadata), { recursive: true });
  if (!options.skipMarker) writeFileSync(join(env, "pyvenv.cfg"), "fixture only\n");
  writeFileSync(metadata, options.metadata ?? distMetadata(name, version));
  return { slot, env, metadata };
}

function observe(tools: ToolConfig, roots: Roots) {
  const gaps: ScannerGap[] = [];
  const packages = inventoryMisePipxTools(tools, roots, (gap) => gaps.push(gap));
  return { packages, gaps };
}

const distribution = (name: string, version: string) => ({
  name,
  version,
});

it("observes exact configured distributions in separate uv and pipx virtual environments", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "lizard", "1.26.1");
  install(installs, "lizard", "1.27.0");
  install(installs, "pip-audit", "2.10.0", {
    pipx: true,
    metadata: distMetadata("Pip_Audit", "2.10.0").replaceAll("\n", "\r\n"),
  });
  assert.deepEqual(
    observe({ "pipx:lizard": "1.26.1", "pipx:pip-audit": "2.10.0", "npm:lizard": "1.0.0" }, roots),
    {
      packages: [distribution("lizard", "1.26.1"), distribution("pip-audit", "2.10.0")],
      gaps: [],
    },
  );
});

it("retains a valid sibling when metadata names the wrong distribution or version", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "lizard", "1.26.1");
  install(installs, "semgrep", "1.23.4", {
    metadata: distMetadata("semgrep-other", "1.23.4"),
  });
  install(installs, "pip-audit", "2.10.0", {
    pipx: true,
    metadata: distMetadata("pip-audit", "2.11.0"),
  });
  const { packages, gaps } = observe(
    { "pipx:semgrep": "1.23.4", "pipx:lizard": "1.26.1", "pipx:pip-audit": "2.10.0" },
    roots,
  );
  assert.deepEqual(packages, [distribution("lizard", "1.26.1")]);
  assert.equal(gaps[0]?.status, "partial");
  assert.match(gaps[0]?.reason ?? "", /expected distribution and version/);
});

it("does not turn a duplicate, malformed or oversized METADATA record into an identity", (t) => {
  const { installs, roots } = fixture(t);
  const badUtf8 = Buffer.concat([Buffer.from(distMetadata("semgrep", "1.23.4")), Buffer.of(0xff)]);
  const metadata = [
    "Metadata-Version: 2.1\nName: semgrep\nVersion: 1.23.4\nVersion: 1.24.0\n\n",
    badUtf8,
    Buffer.alloc(128 * 1024 + 1, 0x20),
  ];
  for (const body of metadata) {
    install(installs, "semgrep", "1.23.4", { metadata: body });
    const { packages, gaps } = observe({ "pipx:semgrep": "1.23.4" }, roots);
    assert.deepEqual(packages, []);
    assert.equal(gaps.length, 1);
  }
});

it("reports missing layouts and refuses direct origin records without reading them", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "pip-audit", "2.10.0", { pipx: true, skipMarker: true });
  const { metadata } = install(installs, "semgrep", "1.23.4");
  writeFileSync(join(dirname(metadata), "direct_url.json"), "opaque fixture bytes");
  const { packages, gaps } = observe(
    { "pipx:semgrep": "1.23.4", "pipx:pip-audit": "2.10.0", "pipx:lizard": "1.26.1" },
    roots,
  );
  assert.deepEqual(packages, []);
  assert.match(gaps[0]?.reason ?? "", /direct origin/);
  assert.match(gaps[0]?.reason ?? "", /unsupported ref, version or layout/);
  assert.doesNotMatch(gaps[0]?.reason ?? "", /opaque fixture bytes/);
});

it("keeps corroborated identity but reports both physical environments as ambiguous", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "semgrep", "1.23.4");
  install(installs, "semgrep", "1.23.4", { pipx: true });
  const { packages, gaps } = observe({ "pipx:semgrep": "1.23.4" }, roots);
  assert.deepEqual(packages, [distribution("semgrep", "1.23.4")]);
  assert.equal(gaps[0]?.status, "partial");
  assert.match(gaps[0]?.reason ?? "", /multiple installed locations/);
});

it("keeps physical latest versions and reports an unsupported hashed layout", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "semgrep", "1.23.4");
  install(installs, "semgrep", "1.24.0", { pipx: true });
  mkdirSync(join(installs, "pipx-semgrep", "1.25.0~uv~abcdef0123456789"));
  const { packages, gaps } = observe({ "pipx:semgrep": "latest" }, roots);
  assert.deepEqual(packages, [
    distribution("semgrep", "1.23.4"),
    distribution("semgrep", "1.24.0"),
  ]);
  assert.equal(gaps[0]?.status, "partial");
});

it(
  "does not follow a version directory to an unrelated environment",
  { skip: process.platform === "win32" ? "directory symlink fixture requires POSIX" : false },
  (t) => {
    const { root, roots, installs } = fixture(t);
    const { slot } = install(join(root, "elsewhere"), "semgrep", "1.23.4");
    const toolRoot = join(installs, "pipx-semgrep");
    mkdirSync(toolRoot, { recursive: true });
    symlinkSync(slot, join(toolRoot, "1.23.4"), "dir");
    const { packages, gaps } = observe({ "pipx:semgrep": "1.23.4" }, roots);
    assert.deepEqual(packages, []);
    assert.match(gaps[0]?.reason ?? "", /unsupported.*layout/);
  },
);

it("ignores other backend refs and refuses an unrecognized pipx ref", (t) => {
  const { roots, installs } = fixture(t);
  install(installs, "semgrep", "1.23.4");
  assert.equal(hasConfiguredMisePipxTools({ "pypi:semgrep": "1.23.4" }), false);
  assert.deepEqual(observe({ "pypi:semgrep": "1.23.4", "aqua:semgrep/semgrep": "1.23.4" }, roots), {
    packages: [],
    gaps: [],
  });
  const { packages, gaps } = observe({ "pipx:semgrep[variant=other]": "1.23.4" }, roots);
  assert.deepEqual(packages, []);
  assert.equal(gaps[0]?.status, "unsupported");
});
