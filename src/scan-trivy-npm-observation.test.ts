import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { observeProjectNpmLockfiles } from "./scan-npm-lock-observation.js";
import { trivyNpmPackageLines, trivyNpmTarget } from "./scan-trivy-npm-observation.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const lock = [
  "{",
  '  "lockfileVersion": 3,',
  '  "packages": {',
  '    "": {},',
  '    "node_modules/demo": {"version": "1.0.0"},',
  '    "node_modules/repeated": {"version": "2.0.0"},',
  '    "node_modules/other/node_modules/repeated": {"version": "2.0.0"}',
  "  }",
  "}",
].join("\n");

function fixture(t: TestContext): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-trivy-npm-observation-")));
  t.after(() => rmTemp(root));
  return root;
}

it("accepts canonical relative lockfile targets and native separators", () => {
  assert.equal(trivyNpmTarget("package-lock.json"), "package-lock.json");
  assert.equal(
    trivyNpmTarget(join("subproject", "npm-shrinkwrap.json")),
    "subproject/npm-shrinkwrap.json",
  );
  assert.equal(
    trivyNpmTarget("subproject\\package-lock.json"),
    process.platform === "win32" ? "subproject/package-lock.json" : undefined,
  );
});

it("refuses absolute paths, traversal, and non-lockfile targets", () => {
  for (const target of [
    null,
    "package.json",
    "/package-lock.json",
    "C:/package-lock.json",
    "C:package-lock.json",
    "\\\\server\\share\\package-lock.json",
    "./package-lock.json",
    "../package-lock.json",
    "nested/../package-lock.json",
    "nested//package-lock.json",
    "nested\\..\\package-lock.json",
    "nested\n/package-lock.json",
  ]) {
    assert.equal(trivyNpmTarget(target), undefined);
  }
});

it("caches exact declarations and omits duplicate package tuples", async (t) => {
  const root = fixture(t);
  mkdirSync(join(root, "nested"));
  writeFileSync(join(root, "nested", "npm-shrinkwrap.json"), lock);
  const before = await observeProjectNpmLockfiles(root);
  const lookup = trivyNpmPackageLines(root, before);
  const lines = lookup("nested/npm-shrinkwrap.json");

  assert.deepEqual(lines, new Map([[JSON.stringify(["demo", "1.0.0"]), 5]]));
  assert.equal(lookup(join("nested", "npm-shrinkwrap.json")), lines);
  assert.equal(lookup("nested/../nested/npm-shrinkwrap.json"), undefined);
});

it("omits coordinates for replaced, unobserved and unreadable lockfile declarations", async (t) => {
  const root = fixture(t);
  const input = join(root, "package-lock.json");
  writeFileSync(input, lock);
  writeFileSync(join(root, "npm-shrinkwrap.json"), "{}");
  mkdirSync(join(root, "created"));
  const before = await observeProjectNpmLockfiles(root);
  renameSync(input, join(root, "original.json"));
  writeFileSync(input, lock);
  writeFileSync(join(root, "created", "package-lock.json"), lock);

  const lookup = trivyNpmPackageLines(root, before);
  assert.equal(lookup("package-lock.json"), undefined);
  assert.equal(lookup("created/package-lock.json"), undefined);
  assert.equal(lookup("npm-shrinkwrap.json"), undefined);
});
