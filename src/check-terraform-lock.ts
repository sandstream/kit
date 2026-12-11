/**
 * `kit check` row: a Terraform root module without a committed `.terraform.lock.hcl`.
 *
 * The lock file pins each provider's version and package hashes; without it `terraform init`
 * resolves the newest provider that matches the constraint, from whatever the registry serves that
 * day (kit-research `hashicorp-ci-bots-hcp-terraform-incident-vs-kit`). HashiCorp's guidance is to
 * commit it. A missing or untracked lock file in a folder whose `.tf` files configure a provider is a
 * warning that names the folders.
 *
 * A root module is a folder whose `.tf` files hold a `provider "<name>"` block, or a `backend` or
 * `cloud` block. A folder under a `modules/` path segment is a child module and has no lock file of
 * its own, so it is not counted. Files are read bounded and nothing is run except `git ls-files`.
 */
import { closeSync, existsSync, fstatSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const NAME = "Terraform provider lock";
const LOCK = ".terraform.lock.hcl";
const MAX_BYTES = 1_000_000;
const SHOWN = 5;
/** A provider, backend or HCP Terraform block at the start of a line: the folder is a root module. */
const ROOT_BLOCK = /^\s*(?:provider\s+"[^"]+"|backend\s+"[^"]+"|cloud)\s*\{/m;

async function gitFiles(root: string, pathspec: string): Promise<string[] | null> {
  const r = await execFileNoThrow(
    "git",
    ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", pathspec],
    { cwd: root, timeout: 10_000, maxBuffer: 16 * 1024 * 1024 },
  );
  if (r.exitCode !== 0 || r.truncated) return null;
  return r.stdout.split("\0").filter(Boolean);
}

async function trackedLocks(root: string): Promise<Set<string> | null> {
  const r = await execFileNoThrow("git", ["ls-files", "-z", "--", `*${LOCK}`], {
    cwd: root,
    timeout: 10_000,
  });
  if (r.exitCode !== 0) return null;
  return new Set(r.stdout.split("\0").filter(Boolean));
}

function folderOf(rel: string): string {
  const cut = rel.lastIndexOf("/");
  return cut < 0 ? "" : rel.slice(0, cut);
}

function isChildOrCache(folder: string): boolean {
  return folder.split("/").some((seg) => seg === "modules" || seg === ".terraform");
}

/** Read through one descriptor: the size checked is the size of the file read. */
function configuresProvider(path: string): boolean {
  let fd: number;
  try {
    fd = openSync(path, "r");
  } catch {
    return false;
  }
  try {
    if (fstatSync(fd).size > MAX_BYTES) return false;
    return ROOT_BLOCK.test(readFileSync(fd, "utf8"));
  } catch {
    return false;
  } finally {
    closeSync(fd);
  }
}

/** Repo-relative folders (`""` for the root) whose `.tf` files make them a root module. */
function terraformRootModules(root: string, tfFiles: readonly string[]): string[] {
  const folders = new Set<string>();
  for (const rel of tfFiles) {
    const folder = folderOf(rel);
    if (folders.has(folder) || isChildOrCache(folder)) continue;
    if (configuresProvider(join(root, ...rel.split("/")))) folders.add(folder);
  }
  return [...folders].sort();
}

function shown(folders: string[]): string {
  const names = folders.slice(0, SHOWN).map((f) => (f ? `${f}/` : "./"));
  return names.join(", ") + (folders.length > SHOWN ? `, +${folders.length - SHOWN} more` : "");
}

export async function checkTerraformLock(root: string): Promise<SecurityCheckResult[]> {
  const tf = await gitFiles(root, "*.tf");
  if (!tf || tf.length === 0) return [];
  const modules = terraformRootModules(root, tf);
  if (modules.length === 0) return [];
  const tracked = await trackedLocks(root);
  if (!tracked) return [];
  const lockOf = (f: string) => (f ? `${f}/${LOCK}` : LOCK);
  const unlocked = modules.filter((f) => !tracked.has(lockOf(f)));
  if (unlocked.length === 0) {
    return [
      {
        category: "supply-chain",
        name: NAME,
        status: "pass",
        detail: `${modules.length} Terraform root module(s) commit ${LOCK}`,
      },
    ];
  }
  const missing = unlocked.filter((f) => !existsSync(join(root, ...lockOf(f).split("/"))));
  const untracked = unlocked.filter((f) => !missing.includes(f));
  const parts = [
    missing.length ? `no ${LOCK} in ${shown(missing)}` : "",
    untracked.length ? `${LOCK} not committed in ${shown(untracked)}` : "",
  ].filter(Boolean);
  return [
    {
      category: "supply-chain",
      name: NAME,
      status: "warn",
      severity: "medium",
      detail: `${unlocked.length} of ${modules.length} Terraform root module(s) configure a provider without a committed lock: ${parts.join("; ")}`,
      files: unlocked.map(lockOf),
      suggestion: `Run \`terraform init\` (or \`terraform providers lock\` for each platform you deploy from) and commit ${LOCK}; do not list it in .gitignore`,
    },
  ];
}
