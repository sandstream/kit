/**
 * `kit check` row: files under `node_modules/` committed to git.
 *
 * A committed `node_modules` is installed code that skips the lockfile, the registry and the install
 * gate: every clone gets it as-is, install scripts included, and a change to it reads as a vendor
 * update in review (kit-research `stayclean-vs-kit`, which measured kit reporting such a package only
 * as a neutral dependency-surface entry). The row counts the tracked files and names the
 * `node_modules` folders they sit in. Only `git ls-files` runs.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const NAME = "tracked node_modules";
const SHOWN = 5;

/** The folder up to and including the first `node_modules` segment, or null. Pure. */
function nodeModulesRoot(rel: string): string | null {
  const parts = rel.split("/");
  const at = parts.indexOf("node_modules");
  return at < 0 || at === parts.length - 1 ? null : `${parts.slice(0, at + 1).join("/")}/`;
}

export async function checkTrackedNodeModules(root: string): Promise<SecurityCheckResult[]> {
  const r = await execFileNoThrow("git", ["ls-files", "-z", "--", ":(glob)**/node_modules/**"], {
    cwd: root,
    timeout: 15_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.exitCode !== 0 || r.truncated) return [];
  const roots = new Map<string, number>();
  for (const rel of r.stdout.split("\0")) {
    const folder = rel && nodeModulesRoot(rel);
    if (folder) roots.set(folder, (roots.get(folder) ?? 0) + 1);
  }
  const total = [...roots.values()].reduce((a, b) => a + b, 0);
  if (total === 0) {
    return [
      {
        category: "supply-chain",
        name: NAME,
        status: "pass",
        detail: "no files under node_modules/ are tracked",
      },
    ];
  }
  const folders = [...roots].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const shown = folders
    .slice(0, SHOWN)
    .map(([f, n]) => `${f} (${n})`)
    .join(", ");
  const more = folders.length > SHOWN ? `, +${folders.length - SHOWN} more` : "";
  return [
    {
      category: "supply-chain",
      name: NAME,
      status: "warn",
      severity: "medium",
      detail: `${total} file(s) under node_modules/ are committed to git and re-install on every clone, past the lockfile and install gate: ${shown}${more}`,
      files: folders.map(([f]) => f),
      suggestion:
        "Remove them from the index (git rm -r --cached <folder>) and add node_modules/ to .gitignore; vendor a dependency on purpose through the package manager instead",
    },
  ];
}
