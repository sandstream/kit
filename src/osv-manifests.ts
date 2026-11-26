/** Inventory of dependency files that rely on the project OSV check. */
import { readdir } from "node:fs/promises";
import { basename, join, relative } from "node:path";

const MANIFESTS = new Set([
  "go.mod",
  "Cargo.lock",
  "composer.lock",
  "Gemfile.lock",
  "pubspec.lock",
]);
const SKIPPED_DIRS = new Set(["node_modules", "target", ".git", "dist", "vendor", ".venv"]);
const MAX_DEPTH = 5;
const MAX_ENTRIES = 5000;

export async function findOsvManifests(
  root: string,
  { excludeProviders = false } = {},
): Promise<{
  files: string[];
  incomplete: boolean;
}> {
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
      if (entry.isFile() && MANIFESTS.has(entry.name)) files.push(relative(root, path));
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
