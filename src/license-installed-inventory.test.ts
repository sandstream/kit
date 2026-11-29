import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { readLicenseInventory } from "./license-installed-inventory.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

interface Manifest {
  name: string;
  version: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  workspaces?: string[];
}

function writeManifest(dir: string, manifest: Manifest): string {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "package.json");
  writeFileSync(path, JSON.stringify(manifest));
  return path;
}

function install(parent: string, slot: string, manifest: Manifest): string {
  const dir = join(parent, "node_modules", ...slot.split("/"));
  writeManifest(dir, manifest);
  return dir;
}

function fixture(t: TestContext, manifest: Omit<Manifest, "name" | "version"> = {}) {
  const workspace = mkdtempSync(join(tmpdir(), "kit-license-inventory-"));
  t.after(() => rmTemp(workspace));
  const root = join(workspace, "project");
  writeManifest(root, { name: "fixture-project", version: "1.0.0", ...manifest });
  return { root, workspace };
}

it("includes transitive packages resolved from nested and hoisted directories", (t) => {
  const { root } = fixture(t, {
    dependencies: { "@fixture/worker": "2.0.0", hoisted: "3.0.0" },
    workspaces: ["packages/*"],
  });
  const worker = install(root, "@fixture/worker", {
    name: "@fixture/worker",
    version: "2.0.0",
    dependencies: { nested: "1.0.0", hoisted: "3.0.0" },
  });
  install(worker, "nested", { name: "nested", version: "1.0.0" });
  install(root, "hoisted", { name: "hoisted", version: "3.0.0" });
  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, undefined);
  assert.deepEqual(
    new Set(inventory.paths.keys()),
    new Set(["fixture-project@1.0.0", "@fixture/worker@2.0.0", "nested@1.0.0", "hoisted@3.0.0"]),
  );
});

it("leaves the root unverified when a private project has no reportable identity", (t) => {
  const { root } = fixture(t);
  writeFileSync(join(root, "package.json"), '{"private":true}');
  assert.equal(readLicenseInventory(root).gap, "unsupported");
});

it("uses each aliased package's installed name and distinct version", (t) => {
  const { root } = fixture(t, {
    dependencies: { alias: "npm:@fixture/original@1.0.0", consumer: "1.0.0" },
  });
  install(root, "alias", { name: "@fixture/original", version: "1.0.0" });
  const consumer = install(root, "consumer", {
    name: "consumer",
    version: "1.0.0",
    dependencies: { alias: "npm:@fixture/original@2.0.0" },
  });
  install(consumer, "alias", { name: "@fixture/original", version: "2.0.0" });
  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, undefined);
  assert.deepEqual(
    new Set(inventory.paths.keys()),
    new Set([
      "fixture-project@1.0.0",
      "@fixture/original@1.0.0",
      "consumer@1.0.0",
      "@fixture/original@2.0.0",
    ]),
  );
});

it("cannot bind one report row to two installations with the same name and version", (t) => {
  const { root } = fixture(t, { dependencies: { worker: "1.0.0", consumer: "1.0.0" } });
  const worker = { name: "worker", version: "1.0.0" };
  install(root, "worker", worker);
  const consumer = install(root, "consumer", {
    name: "consumer",
    version: "1.0.0",
    dependencies: { worker: "1.0.0" },
  });
  install(consumer, "worker", worker);

  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, "unsupported");
});

it("marks absent required dependencies as incomplete", (t) => {
  const { root } = fixture(t, { dependencies: { worker: "1.0.0" } });
  install(root, "worker", {
    name: "worker",
    version: "1.0.0",
    dependencies: { absent: "1.0.0" },
  });
  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, "partial");
  assert.equal(inventory.paths.has("absent@1.0.0"), false);
});

it("includes installed optionals and excludes omitted optionals and development packages", (t) => {
  const { root } = fixture(t, {
    dependencies: { omitted: "1.0.0", worker: "1.0.0" },
    optionalDependencies: { omitted: "1.0.0", present: "1.0.0" },
    devDependencies: { dev: "1.0.0" },
  });
  const worker = install(root, "worker", {
    name: "worker",
    version: "1.0.0",
    devDependencies: { "worker-dev": "1.0.0" },
  });
  install(worker, "worker-dev", { name: "worker-dev", version: "1.0.0" });
  install(root, "dev", { name: "dev", version: "1.0.0" });
  install(root, "unrelated", { name: "unrelated", version: "1.0.0" });
  install(root, "present", { name: "present", version: "1.0.0" });

  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, undefined);
  assert.deepEqual(
    new Set(inventory.paths.keys()),
    new Set(["fixture-project@1.0.0", "worker@1.0.0", "present@1.0.0"]),
  );
});

it("changes the observation when a byte-identical manifest is replaced", (t) => {
  const { root } = fixture(t, { dependencies: { worker: "1.0.0" } });
  const manifest = { name: "worker", version: "1.0.0" };
  const worker = install(root, "worker", manifest);
  const before = readLicenseInventory(root);
  assert.equal(before.gap, undefined);
  assert.ok(before.observation);
  assert.deepEqual(readLicenseInventory(root), before);

  renameSync(join(worker, "package.json"), join(worker, "previous.json"));
  writeManifest(worker, manifest);
  const after = readLicenseInventory(root);
  assert.equal(after.gap, undefined);
  assert.deepEqual(after.paths, before.paths);
  assert.notEqual(after.observation, before.observation);
});

it("refuses an installed package slot linked outside the project", (t) => {
  const { root, workspace } = fixture(t, { dependencies: { worker: "1.0.0" } });
  const external = join(workspace, "outside-worker");
  writeManifest(external, { name: "worker", version: "1.0.0" });
  const modules = join(root, "node_modules");
  mkdirSync(modules);
  symlinkSync(external, join(modules, "worker"), process.platform === "win32" ? "junction" : "dir");

  const inventory = readLicenseInventory(root);
  assert.equal(inventory.gap, "unsupported");
  assert.equal(inventory.paths.has("worker@1.0.0"), false);
});
