import assert from "node:assert/strict";
import {
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import {
  matchesNpmLockObservation,
  observeProjectNpmLockfiles,
  observePlannedNpmLockfiles,
  readObservedNpmLockfile,
} from "./scan-npm-lock-observation.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-npm-lock-observation-")));
  t.after(() => rmTemp(root));
  return root;
}

it("observes the two npm lockfile names under physical relative paths", async (t) => {
  const root = fixture(t);
  const nested = join(root, "sub", "project");
  mkdirSync(nested, { recursive: true });
  const input = join(nested, "npm-shrinkwrap.json");
  const bytes = Buffer.from("{}\n");
  writeFileSync(input, bytes);
  writeFileSync(join(root, "package-lock.json"), bytes);
  writeFileSync(join(root, "package.json"), bytes);

  const files = await observeProjectNpmLockfiles(root);
  assert.deepEqual([...files.keys()], ["package-lock.json", "sub/project/npm-shrinkwrap.json"]);
  const before = files.get("sub/project/npm-shrinkwrap.json");
  const stat = lstatSync(input, { bigint: true });
  assert.ok(matchesNpmLockObservation(before, stat, bytes));
  assert.equal(matchesNpmLockObservation(before, stat, Buffer.from("[]\n")), false);
  assert.equal(matchesNpmLockObservation(undefined, stat, bytes), false);
});

it("rejects a replacement lockfile with the same bytes", async (t) => {
  const root = fixture(t);
  const file = join(root, "package-lock.json");
  const bytes = Buffer.from("{}\n");
  writeFileSync(file, bytes);
  const before = (await observeProjectNpmLockfiles(root)).get("package-lock.json");
  assert.ok(before);
  renameSync(file, join(root, "original.json"));
  writeFileSync(file, bytes);
  assert.equal(matchesNpmLockObservation(before, lstatSync(file, { bigint: true }), bytes), false);
  assert.equal(readObservedNpmLockfile(root, "package-lock.json", before), undefined);
});

it("does not walk directories linked to another location", async (t) => {
  const workspace = fixture(t);
  const project = join(workspace, "project");
  const outside = join(workspace, "outside");
  mkdirSync(project);
  mkdirSync(outside);
  writeFileSync(join(outside, "package-lock.json"), "{}\n");
  const linked = join(project, "linked");
  symlinkSync(outside, linked, process.platform === "win32" ? "junction" : "dir");
  assert.equal((await observeProjectNpmLockfiles(project)).size, 0);
  assert.equal((await observeProjectNpmLockfiles(linked)).size, 0);
});

it(
  "does not observe a symbolic link at a lockfile path",
  {
    skip:
      process.platform === "win32"
        ? "File symlinks can require extra privileges on Windows."
        : false,
  },
  async (t) => {
    const root = fixture(t);
    const other = join(root, "other.json");
    writeFileSync(other, "{}\n");
    symlinkSync(other, join(root, "package-lock.json"));
    assert.equal((await observeProjectNpmLockfiles(root)).size, 0);
  },
);

it("omits oversized lockfiles and bounds the total bytes it observes", async (t) => {
  const root = fixture(t);
  const oversized = join(root, "npm-shrinkwrap.json");
  writeFileSync(oversized, "");
  truncateSync(oversized, 8 * 1024 * 1024 + 1);
  for (let index = 0; index < 5; index++) {
    const folder = join(root, String(index));
    mkdirSync(folder);
    const file = join(folder, "package-lock.json");
    writeFileSync(file, "");
    truncateSync(file, 7 * 1024 * 1024);
  }
  const files = await observeProjectNpmLockfiles(root);
  assert.equal(files.has("npm-shrinkwrap.json"), false);
  assert.equal(files.size, 4);
});

it("observes only planned physical npm lockfiles within the project", (t) => {
  const workspace = fixture(t);
  const root = join(workspace, "project");
  const outside = join(workspace, "outside");
  mkdirSync(join(root, "nested"), { recursive: true });
  mkdirSync(outside);
  const bytes = Buffer.from("{}\n");
  writeFileSync(join(root, "package-lock.json"), bytes);
  writeFileSync(join(root, "nested", "package.json"), bytes);
  writeFileSync(join(root, "nested", "npm-shrinkwrap.json"), bytes);
  writeFileSync(join(outside, "package-lock.json"), bytes);
  symlinkSync(outside, join(root, "linked"), process.platform === "win32" ? "junction" : "dir");

  const input = join("nested", "npm-shrinkwrap.json");
  const files = observePlannedNpmLockfiles(root, [
    input,
    "nested/package.json",
    "nested/../package-lock.json",
    "../outside/package-lock.json",
    join(outside, "package-lock.json"),
    "linked/package-lock.json",
  ]);
  assert.deepEqual([...files.keys()], ["nested/npm-shrinkwrap.json"]);
  const before = files.get("nested/npm-shrinkwrap.json");
  assert.ok(before);
  assert.deepEqual(readObservedNpmLockfile(root, input, before), bytes);
});

it("rejects changed contents and a different path to the observed file", (t) => {
  const root = fixture(t);
  const path = join(root, "package-lock.json");
  const label = "package-lock.json";
  const alias = "npm-shrinkwrap.json";
  const bytes = Buffer.from("{}\n");
  writeFileSync(path, bytes);
  linkSync(path, join(root, alias));
  const before = observePlannedNpmLockfiles(root, [label]).get(label);
  assert.ok(before);
  assert.deepEqual(readObservedNpmLockfile(root, label, before), bytes);
  assert.equal(readObservedNpmLockfile(root, alias, before), undefined);
  writeFileSync(path, "[]\n");
  assert.equal(readObservedNpmLockfile(root, label, before), undefined);
});
