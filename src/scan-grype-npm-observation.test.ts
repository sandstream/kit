import assert from "node:assert/strict";
import {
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
  matchesGrypeNpmLockObservation,
  observeGrypeNpmLockfiles,
} from "./scan-grype-npm-observation.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function fixture(t: TestContext): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-grype-npm-observation-")));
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

  const files = await observeGrypeNpmLockfiles(root);
  assert.deepEqual([...files.keys()], ["package-lock.json", "sub/project/npm-shrinkwrap.json"]);
  const before = files.get("sub/project/npm-shrinkwrap.json");
  const stat = lstatSync(input, { bigint: true });
  assert.ok(matchesGrypeNpmLockObservation(before, stat, bytes));
  assert.equal(matchesGrypeNpmLockObservation(before, stat, Buffer.from("[]\n")), false);
  assert.equal(matchesGrypeNpmLockObservation(undefined, stat, bytes), false);
});

it("rejects a replacement lockfile with the same bytes", async (t) => {
  const root = fixture(t);
  const file = join(root, "package-lock.json");
  const bytes = Buffer.from("{}\n");
  writeFileSync(file, bytes);
  const before = (await observeGrypeNpmLockfiles(root)).get("package-lock.json");
  assert.ok(before);
  renameSync(file, join(root, "original.json"));
  writeFileSync(file, bytes);
  assert.equal(
    matchesGrypeNpmLockObservation(before, lstatSync(file, { bigint: true }), bytes),
    false,
  );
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
  assert.equal((await observeGrypeNpmLockfiles(project)).size, 0);
  assert.equal((await observeGrypeNpmLockfiles(linked)).size, 0);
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
    assert.equal((await observeGrypeNpmLockfiles(root)).size, 0);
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
  const files = await observeGrypeNpmLockfiles(root);
  assert.equal(files.has("npm-shrinkwrap.json"), false);
  assert.equal(files.size, 4);
});
