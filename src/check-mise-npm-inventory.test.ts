import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { inventoryMiseNpmScanners } from "./check-mise-npm-inventory.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PACKAGE = "@socketsecurity/cli";
const TOOL = "npm:" + PACKAGE;
const TOOL_DIR = "npm-socketsecurity-cli";

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-mise-npm-inventory-")));
  t.after(() => rmTemp(root));
  const home = join(root, "home");
  mkdirSync(home);
  const installs = join(root, "chosen-installs");
  const roots = { home, env: { MISE_INSTALLS_DIR: installs } };
  return { root, home, installs, roots };
}

function manifestPath(installs: string, version: string, layout: "lib" | "direct" = "lib") {
  const slot = join(installs, TOOL_DIR, version);
  const prefix = layout === "lib" ? join(slot, "lib") : slot;
  return join(prefix, "node_modules", "@socketsecurity", "cli", "package.json");
}

function write(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

function put(installs: string, version: string, layout: "lib" | "direct" = "lib"): void {
  write(manifestPath(installs, version, layout), JSON.stringify({ name: PACKAGE, version }));
}

function observe(version: string, roots: Parameters<typeof inventoryMiseNpmScanners>[1]) {
  const gaps: ScannerGap[] = [];
  const packages = inventoryMiseNpmScanners({ [TOOL]: version }, roots, (gap) => gaps.push(gap));
  return { packages, gaps };
}

const scanner = (version: string) => ({ name: PACKAGE, version, where: ["mise Kit scanner"] });

it("reads only the pinned version from the effective explicit install directory", (t) => {
  const { home, installs, root } = fixture(t);
  const data = join(root, "lower-priority-data");
  const xdg = join(root, "lower-priority-xdg");
  put(installs, "1.2.3");
  put(installs, "2.0.0");
  for (const other of [join(data, "installs"), join(xdg, "mise", "installs")]) {
    write(manifestPath(other, "1.2.3"), "{ invalid fixture");
  }
  const { packages, gaps } = observe("1.2.3", {
    home,
    env: { MISE_INSTALLS_DIR: installs, MISE_DATA_DIR: data, XDG_DATA_HOME: xdg },
  });
  assert.deepEqual(packages, [scanner("1.2.3")]);
  assert.deepEqual(gaps, []);
});

it("observes every stable latest candidate in both supported manifest layouts", (t) => {
  const { home, root } = fixture(t);
  const data = join(root, "mise-data");
  const installs = join(data, "installs");
  put(installs, "1.2.3", "direct");
  put(installs, "2.0.0");
  write(join(installs, TOOL_DIR, ".mise.backend.toml"), "# mise backend metadata");
  const { packages, gaps } = observe("latest", { home, env: { MISE_DATA_DIR: data } });
  assert.deepEqual(packages, [scanner("1.2.3"), scanner("2.0.0")]);
  assert.deepEqual(gaps, []);
});

it("selects the XDG data directory before the default install directory", (t) => {
  const { home, root } = fixture(t);
  const xdg = join(root, "xdg");
  put(join(xdg, "mise", "installs"), "1.2.3");
  put(join(home, ".local", "share", "mise", "installs"), "2.0.0");
  assert.deepEqual(observe("latest", { home, env: { XDG_DATA_HOME: xdg } }), {
    packages: [scanner("1.2.3")],
    gaps: [],
  });
  assert.deepEqual(observe("latest", { home, env: {} }), {
    packages: [scanner("2.0.0")],
    gaps: [],
  });
});

it("leaves unrelated configured tools outside this inventory", (t) => {
  const { roots, installs } = fixture(t);
  put(installs, "1.2.3");
  const gaps: ScannerGap[] = [];
  const packages = inventoryMiseNpmScanners({ "npm:fixture-other": "1.2.3" }, roots, (gap) =>
    gaps.push(gap),
  );
  assert.deepEqual(packages, []);
  assert.deepEqual(gaps, []);
});

for (const [label, invalidManifest] of [
  ["missing", undefined],
  ["invalid JSON", "{ invalid fixture"],
  ["duplicate version keys", '{"name":"@socketsecurity/cli","version":"1.0.0","version":"1.2.3"}'],
  ["different package", JSON.stringify({ name: "fixture-other", version: "1.2.3" })],
  ["different version", JSON.stringify({ name: PACKAGE, version: "2.0.0" })],
] as const) {
  it("reports incomplete inventory for a " + label + " configured manifest", (t) => {
    const { roots, installs } = fixture(t);
    if (invalidManifest !== undefined) write(manifestPath(installs, "1.2.3"), invalidManifest);
    const { packages, gaps } = observe("1.2.3", roots);
    assert.deepEqual(packages, []);
    assert.ok(gaps.length > 0);
  });
}

it("reports ambiguous layout and retains the package identity seen in both manifests", (t) => {
  const { roots, installs } = fixture(t);
  put(installs, "1.2.3");
  put(installs, "1.2.3", "direct");
  const { packages, gaps } = observe("1.2.3", roots);
  assert.deepEqual(packages, [scanner("1.2.3")]);
  assert.ok(gaps.some((gap) => gap.status === "partial"));
});

it("refuses a matching manifest in an installation marked incomplete", (t) => {
  const { roots, installs } = fixture(t);
  put(installs, "1.2.3");
  write(join(installs, TOOL_DIR, "1.2.3", "incomplete"), "");
  const { packages, gaps } = observe("1.2.3", roots);
  assert.deepEqual(packages, []);
  assert.match(gaps[0]?.reason ?? "", /marked incomplete/);
});

it("reports hashed install directories as unverified without losing a stable sibling", (t) => {
  const { roots, installs } = fixture(t);
  write(
    manifestPath(installs, "1.2.3-9e4ffec0"),
    JSON.stringify({ name: PACKAGE, version: "1.2.3" }),
  );
  const unsupported = observe("latest", roots);
  assert.deepEqual(unsupported.packages, []);
  assert.ok(unsupported.gaps.some((gap) => gap.status === "unsupported"));

  put(installs, "2.0.0");
  const partial = observe("latest", roots);
  assert.deepEqual(partial.packages, [scanner("2.0.0")]);
  assert.ok(partial.gaps.some((gap) => gap.status === "partial"));
});

it(
  "does not follow a configured version directory outside the installs root",
  { skip: process.platform === "win32" ? "directory symlink fixture requires POSIX" : false },
  (t) => {
    const { roots, installs, root } = fixture(t);
    const outside = join(root, "outside-installs");
    put(outside, "1.2.3");
    mkdirSync(join(installs, TOOL_DIR), { recursive: true });
    symlinkSync(join(outside, TOOL_DIR, "1.2.3"), join(installs, TOOL_DIR, "1.2.3"), "dir");
    const { packages, gaps } = observe("1.2.3", roots);
    assert.deepEqual(packages, []);
    assert.ok(gaps.length > 0);
  },
);

it(
  "retains physical versions alongside an unverified latest link",
  { skip: process.platform === "win32" ? "directory symlink fixture requires POSIX" : false },
  (t) => {
    const { roots, installs, root } = fixture(t);
    const outside = join(root, "outside-installs");
    put(outside, "2.0.0");
    put(installs, "1.2.3");
    symlinkSync(join(outside, TOOL_DIR, "2.0.0"), join(installs, TOOL_DIR, "latest"), "dir");
    const { packages, gaps } = observe("latest", roots);
    assert.deepEqual(packages, [scanner("1.2.3")]);
    assert.equal(gaps[0]?.status, "partial");
  },
);
