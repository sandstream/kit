/** Inventory of dependency files for the OSV check and the recursive delegate. */
import { readdir } from "node:fs/promises";
import { basename, join, relative } from "node:path";

const CHECK_FILES = new Set([
  "go.mod",
  "Cargo.lock",
  "composer.lock",
  "Gemfile.lock",
  "pubspec.lock",
  "packages.config",
  "packages.lock.json",
]);
// JS lockfiles osv-scanner reads (its "Supported languages and lockfiles" page lists bun.lock,
// package-lock.json, pnpm-lock.yaml and yarn.lock; not the binary bun.lockb). npm audit covers
// package-lock.json, so only these count when osv-scanner is missing: nothing else checks them.
const UNAUDITED_JS_LOCKFILES = new Set(["bun.lock", "pnpm-lock.yaml", "yarn.lock"]);
// File names from the OSV source format list and its enabled extractors.
const DELEGATE_FILES = new Set([
  ...CHECK_FILES,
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
  "npm-shrinkwrap.json",
  "osv-scanner-custom.json",
  "package_config.json",
  "package-lock.json",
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

interface ManifestOptions {
  excludeProviders: boolean;
  delegate: boolean;
  jsLockfiles: boolean;
}

/** True when the walk lists `name` in `dir` as a dependency file. */
function isManifest(name: string, dir: string, opts: ManifestOptions): boolean {
  if (opts.delegate) return isDelegateFile(name, dir);
  return CHECK_FILES.has(name) || (opts.jsLockfiles && UNAUDITED_JS_LOCKFILES.has(name));
}

/** True when the walk goes down into the directory `name` in `dir`. */
function descendsInto(name: string, dir: string, opts: ManifestOptions): boolean {
  if (SKIPPED_DIRS.has(name)) return false;
  return !(opts.excludeProviders && name === "providers" && basename(dir) === ".terraform");
}

export async function findOsvManifests(
  root: string,
  { excludeProviders = false, delegate = false, jsLockfiles = false } = {},
): Promise<{
  files: string[];
  incomplete: boolean;
}> {
  const opts = { excludeProviders, delegate, jsLockfiles };
  let remaining = MAX_ENTRIES;
  let incomplete = false;
  const files: string[] = [];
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
      const listed = entry.isFile() || (delegate && entry.isSymbolicLink());
      if (listed && isManifest(entry.name, dir, opts)) files.push(relative(root, path));
      if (!entry.isDirectory() || !descendsInto(entry.name, dir, opts)) continue;
      if (depth >= MAX_DEPTH) incomplete = true;
      else await walk(path, depth + 1);
    }
  };
  await walk(root, 0);
  return { files: files.sort(), incomplete };
}
