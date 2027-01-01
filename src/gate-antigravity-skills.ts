/**
 * Antigravity (`agy`) skill visibility row for `kit check` (issue #1532).
 *
 * Antigravity discovers global skills from `~/.agents/skills/` (plus `~/.gemini/config/skills/`
 * and `~/.gemini/antigravity/skills/`) and workspace skills from `.agents/skills/`, NOT
 * `~/.claude/skills/` or `.claude/skills/`. When Antigravity is present and skills exist only
 * under Claude Code's directories, `kit check` warns instead of silently letting Antigravity
 * miss them.
 */
import { existsSync, readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { claudeConfigHome, type HarnessEnv } from "./claude-config-home.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "antigravity skill visibility";
const MAX_SHOWN = 5;

export interface AntigravitySkillVisibilityOptions {
  home?: string;
  env?: HarnessEnv;
}

function hasSkillDoc(dir: string, entryName: string): boolean {
  try {
    return statSync(join(dir, entryName, "SKILL.md")).isFile();
  } catch {
    return false;
  }
}

function listSkillNames(dir: string): string[] {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return [];
  }
  const names: string[] = [];
  for (const name of entries) {
    if (name.startsWith(".") || name === "synced") continue;
    if (hasSkillDoc(dir, name)) names.push(name);
  }
  return names;
}

function isAntigravityPresent(root: string): boolean {
  return existsSync(join(root, ".agents"));
}

/**
 * Report when skills installed in Claude Code's directories are invisible to Antigravity.
 * Returns `undefined` when the project has no `.agents/` directory or Claude Code has no skills.
 */
export function antigravitySkillVisibility(
  root: string,
  opts: AntigravitySkillVisibilityOptions = {},
): SecurityCheckResult | undefined {
  const home = opts.home ?? homedir();
  const env = opts.env ?? (opts.home === undefined ? process.env : {});
  if (!isAntigravityPresent(root)) return undefined;

  const claudeDirs = [
    join(root, ".claude", "skills"),
    join(claudeConfigHome(home, env).dir, "skills"),
  ];
  const agyDirs = [
    join(root, ".agents", "skills"),
    join(home, ".agents", "skills"),
    join(home, ".gemini", "config", "skills"),
    join(home, ".gemini", "antigravity", "skills"),
  ];

  const claudeSkills = new Set<string>();
  for (const dir of claudeDirs) {
    for (const name of listSkillNames(dir)) claudeSkills.add(name);
  }
  if (claudeSkills.size === 0) return undefined;

  const agySkills = new Set<string>();
  for (const dir of agyDirs) {
    for (const name of listSkillNames(dir)) agySkills.add(name);
  }

  const missing = [...claudeSkills].filter((name) => !agySkills.has(name)).sort();
  if (missing.length === 0) {
    return {
      name: NAME,
      category: "exposure",
      status: "pass",
      detail: `all ${claudeSkills.size} Claude Code skill(s) are also visible to Antigravity`,
    };
  }

  const shown = missing.slice(0, MAX_SHOWN).join(", ");
  const extra = missing.length > MAX_SHOWN ? ` (+${missing.length - MAX_SHOWN} more)` : "";
  return {
    name: NAME,
    category: "exposure",
    status: "warn",
    severity: "low",
    detail: `${missing.length} skill(s) installed in Claude Code are invisible to Antigravity: ${shown}${extra}`,
    suggestion:
      "Mirror or symlink needed skills into ~/.agents/skills/ (global) or .agents/skills/ (project) so Antigravity discovers them.",
  };
}
