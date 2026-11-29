/** Inventory of dependency files for the OSV check and the recursive delegate. */
import type { Dirent } from "node:fs";
import { readdir } from "node:fs/promises";
import { basename, join, relative } from "node:path";

const CHECK_FILES = new Set([
  "go.mod",
  "Cargo.lock",
  "composer.lock",
  "Gemfile.lock",
  "pubspec.lock",
]);
const NPM_LOCK_FILES = new Set(["package-lock.json", "npm-shrinkwrap.json"]);
// File names from the OSV source format list and its enabled extractors.
const DELEGATE_FILES = new Set([
  ...CHECK_FILES,
  ...NPM_LOCK_FILES,
  "buildscript-gradle.lockfile",
  "bun.lock",
  "cabal.project.freeze",
  "conan.lock",
  "deps.json",
  "Directory.Build.props",
  "Directory.Packages.props",
  "gems.locked",
  "gradle.lockfile",
  "mix.lock",
  "osv-scanner-custom.json",
  "package_config.json",
  "Package.resolved",
  "packages.config",
  "packages.lock.json",
  "pdm.lock",
  "Pipfile.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "pom.xml",
  "pylock.toml",
  "renv.lock",
  "stack.yaml.lock",
  "uv.lock",
  "yarn.lock",
]);
const SKIPPED_DIRS = new Set(["node_modules", "target", ".git", "dist", "vendor", ".venv"]);
const MAX_DEPTH = 5;
const MAX_ENTRIES = 5000;

function isDelegateFile(name: string, dir: string): boolean {
  return (
    DELEGATE_FILES.has(name) ||
    /\.(?:deps\.json|csproj)$/.test(name) ||
    (name.endsWith(".txt") && name.includes("requirements")) ||
    (name === "verification-metadata.xml" && basename(dir) === "gradle")
  );
}

type ManifestOptions = { excludeProviders?: boolean; delegate?: boolean };
type ManifestInventory = { files: string[]; incomplete: boolean };

export function isOsvCargoLockName(name: string): boolean {
  return (
    name === "Cargo.lock" || (process.platform === "win32" && name.toLowerCase() === "cargo.lock")
  );
}

export function osvRegistryLockKind(name: string): "composer" | "gem" | "pub" | undefined {
  const windows = process.platform === "win32";
  const file = windows ? name.toLowerCase() : name;
  if (file === "composer.lock") return "composer";
  if (file === "gems.locked" || file === (windows ? "gemfile.lock" : "Gemfile.lock")) return "gem";
  if (file === "pubspec.lock") return "pub";
  return undefined;
}

function isOsvGoModName(name: string): boolean {
  return name === "go.mod" || (process.platform === "win32" && name.toLowerCase() === "go.mod");
}

export function findOsvManifests(
  root: string,
  options: ManifestOptions = {},
): Promise<ManifestInventory> {
  return walkOsvManifests(root, options);
}

export async function findOsvCheckManifests(
  root: string,
): Promise<ManifestInventory & { npmFiles: string[] }> {
  const npmFiles: string[] = [];
  const inventory = await walkOsvManifests(root, {}, npmFiles);
  return { ...inventory, npmFiles: npmFiles.sort() };
}

async function walkOsvManifests(
  root: string,
  { excludeProviders = false, delegate = false }: ManifestOptions,
  npmFiles?: string[],
): Promise<ManifestInventory> {
  let remaining = MAX_ENTRIES;
  let incomplete = false;
  const files: string[] = [];
  const collect = (entry: Dirent, dir: string, path: string): void => {
    const inventory =
      isOsvCargoLockName(entry.name) ||
      isOsvGoModName(entry.name) ||
      osvRegistryLockKind(entry.name) !== undefined;
    const expected = delegate ? isDelegateFile(entry.name, dir) : CHECK_FILES.has(entry.name);
    // The inventory reader must see an exact lock name even when its file type prevents reading it.
    if (inventory || (expected && (entry.isFile() || (delegate && entry.isSymbolicLink())))) {
      files.push(relative(root, path));
    }
    if (npmFiles && entry.isFile() && NPM_LOCK_FILES.has(entry.name)) {
      npmFiles.push(relative(root, path));
    }
  };
  const walk = async (dir: string, depth: number): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      incomplete = true;
      return;
    }
    for (const entry of entries) {
      if (remaining-- <= 0) {
        incomplete = true;
        return;
      }
      const path = join(dir, entry.name);
      collect(entry, dir, path);
      if (!entry.isDirectory() || SKIPPED_DIRS.has(entry.name)) continue;
      if (excludeProviders && entry.name === "providers" && basename(dir) === ".terraform")
        continue;
      if (depth >= MAX_DEPTH) incomplete = true;
      else await walk(path, depth + 1);
    }
  };
  await walk(root, 0);
  return { files: files.sort(), incomplete };
}
