import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { findOsvCheckManifests, findOsvManifests } from "./osv-manifests.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

async function inTempDir(files: string[], body: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "kit-osv-"));
  try {
    for (const file of files) {
      const full = join(dir, file);
      mkdirSync(join(full, ".."), { recursive: true });
      writeFileSync(full, "");
    }
    await body(dir);
  } finally {
    rmTemp(dir);
  }
}

it("finds a manifest at the repo root", () =>
  inTempDir(["Cargo.lock"], async (dir) => {
    assert.deepEqual(await findOsvManifests(dir), {
      files: [join("Cargo.lock")],
      incomplete: false,
    });
  }));

it("finds a Rust lockfile in a subproject such as src-tauri", () =>
  inTempDir(["package.json", "src-tauri/Cargo.lock"], async (dir) => {
    assert.deepEqual(await findOsvManifests(dir), {
      files: [join("src-tauri", "Cargo.lock")],
      incomplete: false,
    });
  }));

it("finds a go.mod two levels down", () =>
  inTempDir(["services/api/go.mod"], async (dir) => {
    assert.deepEqual(await findOsvManifests(dir), {
      files: [join("services", "api", "go.mod")],
      incomplete: false,
    });
  }));

it("ignores manifests inside node_modules, target and .git", () =>
  inTempDir(
    ["node_modules/x/Cargo.lock", "target/debug/Cargo.lock", ".git/Cargo.lock"],
    async (dir) => {
      assert.deepEqual(await findOsvManifests(dir), { files: [], incomplete: false });
    },
  ));

it("returns false when no ecosystem manifest exists", () =>
  inTempDir(["package.json", "src/index.ts"], async (dir) => {
    assert.deepEqual(await findOsvManifests(dir), { files: [], incomplete: false });
  }));

it("lists sibling manifests and records a bounded inventory", () =>
  inTempDir(["go.mod", "nested/Cargo.lock", "a/b/c/d/e/f/Gemfile.lock"], async (dir) => {
    assert.deepEqual(await findOsvManifests(dir), {
      files: ["go.mod", join("nested", "Cargo.lock")],
      incomplete: true,
    });
  }));

it("inventories source formats through the delegate while keeping the check scope", () =>
  inTempDir(
    [
      "go.mod",
      "package-lock.json",
      "web/pnpm-lock.yaml",
      "web/npm-shrinkwrap.json",
      "web/yarn.lock",
      "edge/bun.lock",
      "service/requirements.txt",
      "service/requirements-dev.txt",
      "service/uv.lock",
      "gradle/verification-metadata.xml",
      "unrelated/verification-metadata.xml",
      "dotnet/App.deps.json",
      "dotnet/Directory.Packages.props",
      "dotnet/App.csproj",
      "swift/Package.resolved",
      "project/pom.xml",
      "osv-scanner-custom.json",
      "node_modules/peer/package-lock.json",
    ],
    async (dir) => {
      const { files, incomplete } = await findOsvManifests(dir, { delegate: true });
      assert.deepEqual(
        files,
        [
          "go.mod",
          "package-lock.json",
          join("web", "pnpm-lock.yaml"),
          join("web", "npm-shrinkwrap.json"),
          join("web", "yarn.lock"),
          join("edge", "bun.lock"),
          join("service", "requirements.txt"),
          join("service", "requirements-dev.txt"),
          join("service", "uv.lock"),
          join("gradle", "verification-metadata.xml"),
          join("dotnet", "App.deps.json"),
          join("dotnet", "Directory.Packages.props"),
          join("dotnet", "App.csproj"),
          join("swift", "Package.resolved"),
          join("project", "pom.xml"),
          "osv-scanner-custom.json",
        ].sort(),
      );
      assert.equal(incomplete, false);
      assert.deepEqual(await findOsvManifests(dir), { files: ["go.mod"], incomplete: false });
      assert.deepEqual(await findOsvCheckManifests(dir), {
        files: ["go.mod"],
        incomplete: false,
        npmFiles: ["package-lock.json", join("web", "npm-shrinkwrap.json")],
        pythonFiles: [join("service", "requirements-dev.txt"), join("service", "requirements.txt")],
      });
    },
  ));

it("limits npm candidates to physical files in the same bounded check walk", () =>
  inTempDir(
    [
      "Cargo.lock",
      "a/b/c/d/e/package-lock.json",
      "a/b/c/d/e/f/npm-shrinkwrap.json",
      "vendor/npm-shrinkwrap.json",
      "project/npm-shrinkwrap.json/placeholder",
    ],
    async (dir) => {
      symlinkSync(
        join(dir, "vendor"),
        join(dir, "linked"),
        process.platform === "win32" ? "junction" : "dir",
      );
      assert.deepEqual(await findOsvCheckManifests(dir), {
        files: ["Cargo.lock"],
        incomplete: true,
        npmFiles: [join("a", "b", "c", "d", "e", "package-lock.json")],
        pythonFiles: [],
      });
    },
  ));

it(
  "limits linked lockfile support to delegate discovery",
  { skip: process.platform === "win32" ? "File symlinks may need privileges on Windows." : false },
  () =>
    inTempDir(["other.json"], async (dir) => {
      symlinkSync(join(dir, "other.json"), join(dir, "package-lock.json"));
      assert.deepEqual(await findOsvCheckManifests(dir), {
        files: [],
        incomplete: false,
        npmFiles: [],
        pythonFiles: [],
      });
      assert.deepEqual(await findOsvManifests(dir, { delegate: true }), {
        files: ["package-lock.json"],
        incomplete: false,
      });
    }),
);
