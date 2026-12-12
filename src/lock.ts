/**
 * Lock file management for kit
 * Tracks exact versions of skills and CLI tools
 */

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const KIT_DIR = ".kit";
const KIT_META_FILE = "kit.json";
const SKILLS_LOCK_FILE = "skills-lock.json";
const CLI_LOCK_FILE = "cli-lock.json";
export const CLI_LOCK_SOURCE = `${KIT_DIR}/${CLI_LOCK_FILE}`;

export interface SkillsLock {
  version: number;
  kit?: string;
  skills: Record<string, SkillLockEntry>;
}

export interface SkillLockEntry {
  source: string;
  sourceType: "clawhub" | "github" | "github-private" | "local";
  computedHash: string;
  auth?: string;
  installedAt: string;
}

export interface CliLock {
  version: number;
  tools: Record<string, CliLockEntry>;
  /**
   * Vendor-CLI identity pins (`kit tools pin`): tool → `<platform>-<arch>` → the file, hash and
   * version someone accepted. Written only by `kit tools pin`; see `vendor-cli-pin.ts`.
   */
  identity?: Record<string, Record<string, CliIdentity>>;
}

export interface CliIdentity {
  /** The realpath that was hashed; `~/…` (forward slashes) when under the home directory. */
  path: string;
  sha256: string;
  /** What `--version` reported when it was pinned. */
  version: string;
  size: number;
  pinnedAt: string;
  /**
   * Win32 only: the CLI is an npm-style `.cmd` shim, and `path`/`sha256` above are the program it
   * starts (the JS entry or `.exe`). The shim is pinned too, so a shim edited to point elsewhere
   * is caught even when the old entry is untouched.
   */
  shim?: { path: string; sha256: string };
}

export interface CliLockEntry {
  version: string;
  source: "mise" | "npm" | "pip" | "manual";
  /**
   * The installer kit actually measured, when it has no name in `source`'s four-value
   * vocabulary (`brew`, `system`, `cargo`, `kit-shim`, …). Added because the lock said `mise`
   * for `/opt/homebrew/bin/vercel` and had no way to say otherwise (#500).
   */
  sourceDetail?: string;
  /** The resolved executable the version was read from — the evidence behind the entry. */
  path?: string;
  auth?: string;
  installedAt: string;
}

/**
 * kit metadata - identifies which kit this project uses
 */
export interface kitMeta {
  name: string; // e.g., "sandstream/standard"
  version: string; // e.g., "1.2.0"
}

/**
 * Get the .kit directory path
 */
/**
 * The project's `.kit/` directory. `cwd` is optional and defaults to `process.cwd()` — but it is
 * NOT optional in correctness terms for any caller that has a project directory of its own. The MCP
 * server's `kit_context` reported the SERVER's lock state as if it were the target project's,
 * because `checkLockFiles` called the readers with no cwd and they resolved from the process.
 */
function getkitDir(cwd?: string): string {
  return resolve(cwd ?? process.cwd(), KIT_DIR);
}

/**
 * Ensure .kit directory exists
 */
async function ensurekitDir(cwd?: string): Promise<void> {
  const dir = getkitDir(cwd);
  if (!existsSync(dir)) {
    await mkdir(dir, { recursive: true });
  }
}

/**
 * Read skills lock file
 */
export async function readSkillsLock(cwd?: string): Promise<SkillsLock | null> {
  const lockPath = resolve(getkitDir(cwd), SKILLS_LOCK_FILE);

  if (!existsSync(lockPath)) {
    return null;
  }

  try {
    const content = await readFile(lockPath, "utf-8");
    return JSON.parse(content) as SkillsLock;
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to read ${SKILLS_LOCK_FILE}:`, error);
    return null;
  }
}

/**
 * Write skills lock file
 */
export async function writeSkillsLock(lock: SkillsLock, cwd?: string): Promise<void> {
  await ensurekitDir(cwd);
  const lockPath = resolve(getkitDir(cwd), SKILLS_LOCK_FILE);

  try {
    const content = JSON.stringify(lock, null, 2) + "\n";
    await writeFile(lockPath, content, "utf-8");
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to write ${SKILLS_LOCK_FILE}:`, error);
    throw error;
  }
}

/**
 * Read CLI lock file
 */
export async function readCliLock(cwd?: string): Promise<CliLock | null> {
  const lockPath = resolve(getkitDir(cwd), CLI_LOCK_FILE);

  if (!existsSync(lockPath)) {
    return null;
  }

  try {
    const content = await readFile(lockPath, "utf-8");
    return JSON.parse(content) as CliLock;
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to read ${CLI_LOCK_FILE}:`, error);
    return null;
  }
}

type CliLockSnapshot =
  | { status: "complete"; lock: CliLock; text: string }
  | { status: "missing" | "unavailable" | "malformed" };

/** Use one regular-file snapshot for the accepted pin and its source coordinates. */
export function readCliLockSnapshot(cwd: string): CliLockSnapshot {
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(resolve(getkitDir(cwd), CLI_LOCK_FILE));
  } catch {
    return { status: "unavailable" };
  }
  if (bytes === null) return { status: "missing" };
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const lock = JSON.parse(text) as CliLock | null;
    if (!lock || typeof lock !== "object" || Array.isArray(lock)) return { status: "malformed" };
    const map = lock.identity;
    if (map !== undefined && (!map || typeof map !== "object" || Array.isArray(map))) {
      return { status: "malformed" };
    }
    return { status: "complete", lock, text };
  } catch {
    return { status: "malformed" };
  }
}

/**
 * Write CLI lock file
 */
export async function writeCliLock(lock: CliLock, cwd?: string): Promise<void> {
  await ensurekitDir(cwd);
  const lockPath = resolve(getkitDir(cwd), CLI_LOCK_FILE);

  try {
    const content = JSON.stringify(lock, null, 2) + "\n";
    await writeFile(lockPath, content, "utf-8");
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to write ${CLI_LOCK_FILE}:`, error);
    throw error;
  }
}

/**
 * Read kit metadata file
 */
export async function readkitMeta(cwd?: string): Promise<kitMeta | null> {
  const metaPath = resolve(getkitDir(cwd), KIT_META_FILE);

  if (!existsSync(metaPath)) {
    return null;
  }

  try {
    const content = await readFile(metaPath, "utf-8");
    return JSON.parse(content) as kitMeta;
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to read ${KIT_META_FILE}:`, error);
    return null;
  }
}

/**
 * Write kit metadata file
 */
export async function writekitMeta(meta: kitMeta, cwd?: string): Promise<void> {
  await ensurekitDir(cwd);
  const metaPath = resolve(getkitDir(cwd), KIT_META_FILE);

  try {
    const content = JSON.stringify(meta, null, 2) + "\n";
    await writeFile(metaPath, content, "utf-8");
  } catch (error) {
    // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring -- interpolates a module-level constant filename, not user input
    console.error(`Failed to write ${KIT_META_FILE}:`, error);
    throw error;
  }
}

/**
 * Pin identifier for a skill: sha256 of "source@version" (first 16 hex chars).
 * This identifies WHICH skill + version the lockfile pinned — it is NOT a
 * content-integrity hash and does not detect tampering of fetched skill content.
 * Content verification is tracked separately; kit's public docs do not claim
 * content verification, so this stays honest.
 */
function computeSkillHash(source: string, version: string): string {
  const content = `${source}@${version}`;
  return createHash("sha256").update(content).digest("hex").substring(0, 16);
}

/**
 * Parse version string to extract source and determine sourceType
 * Handles formats like:
 * - "^2.0" or "1.2.3" → clawhub (default registry)
 * - "github:owner/repo@tag" → github
 * - "get-convex/agent-skills" → github
 * - "./local/path" → local
 */
function parseSkillVersion(
  skillName: string,
  version: string,
): {
  source: string;
  sourceType: SkillLockEntry["sourceType"];
  auth?: string;
} {
  // Local path
  if (version.startsWith("./") || version.startsWith("../") || version.startsWith("/")) {
    return {
      source: version,
      sourceType: "local",
    };
  }

  // GitHub explicit format: github:owner/repo or github:owner/repo@tag
  if (version.startsWith("github:")) {
    const source = version.substring(7); // Remove "github:" prefix
    return {
      source,
      sourceType: "github",
      auth: "github",
    };
  }

  // GitHub org/repo format (e.g., "get-convex/agent-skills")
  if (version.includes("/") && !version.startsWith("http")) {
    return {
      source: version,
      sourceType: "github",
      auth: "github",
    };
  }

  // Default to clawhub for semver versions
  return {
    source: `${skillName}@${version}`,
    sourceType: "clawhub",
  };
}

/**
 * Update skills lock with installed skills
 * Accepts version strings and converts to hash-based format
 */
export async function updateSkillsLock(
  skills: Record<string, string>,
  kit?: string,
  cwd?: string,
): Promise<void> {
  const existing = await readSkillsLock(cwd);

  const lock: SkillsLock = {
    version: 1,
    kit: kit || existing?.kit,
    skills: {},
  };

  // Preserve existing entries and merge with new ones
  if (existing) {
    lock.skills = { ...existing.skills };
  }

  // Add/update skills
  for (const [name, version] of Object.entries(skills)) {
    const parsed = parseSkillVersion(name, version);
    const existingEntry = lock.skills[name];

    lock.skills[name] = {
      source: parsed.source,
      sourceType: parsed.sourceType,
      computedHash: existingEntry?.computedHash || computeSkillHash(parsed.source, version),
      auth: parsed.auth || existingEntry?.auth,
      installedAt: existingEntry?.installedAt || new Date().toISOString(),
    };
  }

  await writeSkillsLock(lock, cwd);
}

/**
 * Update CLI lock with installed tools
 */
export async function updateCliLock(
  tools: Record<
    string,
    {
      version: string;
      source: CliLockEntry["source"];
      sourceDetail?: string;
      path?: string;
      auth?: string;
    }
  >,
  cwd?: string,
): Promise<void> {
  const existing = await readCliLock(cwd);

  const lock: CliLock = {
    version: 1,
    tools: {},
    // Identity pins are not this writer's to drop: only `kit tools pin` changes them.
    ...(existing?.identity ? { identity: existing.identity } : {}),
  };

  // Preserve existing entries and merge with new ones
  if (existing) {
    lock.tools = { ...existing.tools };
  }

  // Add/update tools
  for (const [name, info] of Object.entries(tools)) {
    lock.tools[name] = {
      version: info.version,
      source: info.source,
      sourceDetail: info.sourceDetail,
      path: info.path,
      auth: info.auth,
      installedAt: new Date().toISOString(),
    };
  }

  await writeCliLock(lock, cwd);
}

/**
 * Check if lock files are in sync with config
 */
export interface LockStatus {
  skillsLockExists: boolean;
  cliLockExists: boolean;
  skillsInSync: boolean;
  cliInSync: boolean;
  missingSkills: string[];
  missingTools: string[];
}

export async function checkLockStatus(
  configSkills: Record<string, string>,
  configTools: Record<string, string>,
): Promise<LockStatus> {
  const skillsLock = await readSkillsLock();
  const cliLock = await readCliLock();

  const status: LockStatus = {
    skillsLockExists: skillsLock !== null,
    cliLockExists: cliLock !== null,
    skillsInSync: true,
    cliInSync: true,
    missingSkills: [],
    missingTools: [],
  };

  // Check skills
  if (!skillsLock) {
    status.skillsInSync = false;
    status.missingSkills = Object.keys(configSkills);
  } else {
    for (const skillName of Object.keys(configSkills)) {
      if (!skillsLock.skills[skillName]) {
        status.skillsInSync = false;
        status.missingSkills.push(skillName);
      }
    }
  }

  // Check tools
  if (!cliLock) {
    status.cliInSync = false;
    status.missingTools = Object.keys(configTools);
  } else {
    for (const toolName of Object.keys(configTools)) {
      if (!cliLock.tools[toolName]) {
        status.cliInSync = false;
        status.missingTools.push(toolName);
      }
    }
  }

  return status;
}
