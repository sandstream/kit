import { access } from "node:fs/promises";
import { resolve, join } from "node:path";
import { homedir } from "node:os";
import { claudeConfigHome, type HarnessEnv } from "./claude-config-home.js";
import type { SkillsConfig } from "./config.js";

export interface SkillCheckResult {
  name: string;
  versionSpec: string;
  required: boolean;
  installed: boolean;
}

export interface CheckSkillsOptions {
  cwd?: string;
  home?: string;
  env?: HarnessEnv;
}

function skillSearchDirs(opts: CheckSkillsOptions = {}): string[] {
  const home = opts.home ?? homedir();
  const env = opts.env ?? (opts.home === undefined ? process.env : {});
  const dirs = [
    join(home, ".npm-global", "lib", "node_modules", "openclaw", "skills"),
    join(claudeConfigHome(home, env).dir, "skills"),
    join(home, ".agents", "skills"),
    join(home, ".gemini", "config", "skills"),
    join(home, ".gemini", "antigravity", "skills"),
  ];
  if (opts.cwd) {
    dirs.push(join(opts.cwd, ".claude", "skills"), join(opts.cwd, ".agents", "skills"));
  }
  return dirs;
}

async function isSkillInstalled(name: string, dirs: readonly string[]): Promise<boolean> {
  for (const base of dirs) {
    try {
      await access(resolve(base, name, "SKILL.md"));
      return true;
    } catch {
      /* check next skill directory */
    }
  }
  return false;
}

export async function checkSkills(
  config: SkillsConfig,
  opts: CheckSkillsOptions = {},
): Promise<SkillCheckResult[]> {
  const dirs = skillSearchDirs(opts);
  const results: SkillCheckResult[] = [];

  for (const [name, versionSpec] of Object.entries(config.required ?? {})) {
    const installed = await isSkillInstalled(name, dirs);
    results.push({ name, versionSpec, required: true, installed });
  }

  for (const [name, versionSpec] of Object.entries(config.optional ?? {})) {
    const installed = await isSkillInstalled(name, dirs);
    results.push({ name, versionSpec, required: false, installed });
  }

  return results;
}
