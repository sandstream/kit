// `kit mod`: the Claude Code mod kit ships, kit-health. `kit mod` shows what is installed,
// `kit mod install` installs it from this kit's `plugins/` folder, and `kit mod update` refreshes an
// installed mod to this kit's version (`kit upgrade --self` runs it). kit never installs the mod
// unasked: `update` does nothing when it is not installed.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { c } from "../utils/colors.js";
import { execFileNoThrow } from "../utils/execFileNoThrow.js";
import { hasFlag } from "../utils/flags.js";
import {
  bundledMarketplaceDir,
  hasBundledMarketplace,
  LEGACY_MOD_ID,
  MOD_ID,
  modSteps,
  readModState,
  type ClaudeRunner,
  type ModState,
} from "../bundled-mod.js";

const USAGE = "Usage: kit mod [install|update] [--json]";

const runClaude: ClaudeRunner = (args) => execFileNoThrow("claude", args, { timeout: 120_000 });

/** The version of the mod in this kit's `plugins/` folder. */
function bundledVersion(dir: string): string {
  const manifest = join(dir, "kit-health", ".claude-plugin", "plugin.json");
  return (JSON.parse(readFileSync(manifest, "utf8")) as { version: string }).version;
}

function printState(state: ModState, dir: string, bundled: string): void {
  console.log(`\n${c.bold}kit's Claude Code mod${c.reset} (${MOD_ID})\n`);
  if (!state.claude) {
    console.log(`  ${c.yellow}!${c.reset} claude did not run, so kit cannot say what is installed`);
    return;
  }
  const mark = state.installed === bundled ? `${c.green}✓${c.reset}` : `${c.yellow}!${c.reset}`;
  console.log(`  ${mark} installed: ${state.installed ?? "no"}; this kit ships ${bundled}`);
  console.log(
    `    ${c.dim}marketplace kit: ${state.marketplace ?? "not added"} (kit's: ${dir})${c.reset}`,
  );
  if (state.legacy)
    console.log(
      `  ${c.yellow}!${c.reset} ${LEGACY_MOD_ID} from the mod's own repository is installed; kit mod install replaces it`,
    );
  if (state.installed === null)
    console.log(`\n  ${c.dim}Run kit mod install to install it.${c.reset}`);
  else if (state.installed !== bundled)
    console.log(`\n  ${c.dim}Run kit mod update to bring it to ${bundled}.${c.reset}`);
}

/** Runs `steps` in order and stops at the first that fails. */
async function runSteps(steps: string[][]): Promise<boolean> {
  for (const step of steps) {
    console.log(`  ${c.dim}claude ${step.join(" ")}${c.reset}`);
    const r = await runClaude(step);
    if (!r.ok) {
      const why = (r.stderr || r.stdout).trim().split("\n")[0] ?? "";
      console.error(`${c.red}✗ claude ${step.slice(0, 2).join(" ")} failed: ${why}${c.reset}`);
      return false;
    }
  }
  return true;
}

async function change(mode: "install" | "update", dir: string): Promise<boolean> {
  const state = await readModState(runClaude);
  if (!state.claude) {
    console.error(
      `${c.yellow}!${c.reset} claude did not run; the mod was not ${mode === "install" ? "installed" : "updated"}`,
    );
    return mode === "update"; // an upgrade on a machine without Claude Code is not a failure
  }
  const steps = modSteps(state, dir, mode);
  if (steps.length === 0) {
    console.log(
      `${c.dim}kit-health is not installed; nothing to update (kit mod install installs it).${c.reset}`,
    );
    return true;
  }
  if (!(await runSteps(steps))) return false;
  console.log(
    `${c.green}✓${c.reset} ${MOD_ID} ${bundledVersion(dir)}. Restart Claude Code to load it.`,
  );
  return true;
}

export async function cmdMod(): Promise<boolean> {
  // The subcommand is argv[3], where the read-only guard (src/read-only-surface.ts) reads it. Any
  // other word is refused, so `kit mod --json install` cannot pass the guard as a read.
  const words = process.argv.slice(3).filter((a) => !a.startsWith("-"));
  const sub = process.argv[3]?.startsWith("-") ? undefined : process.argv[3];
  if (words.length > (sub === undefined ? 0 : 1))
    throw Object.assign(new Error(USAGE), { code: "KIT_USAGE_ERROR" });
  const dir = bundledMarketplaceDir();
  if (!hasBundledMarketplace(dir)) {
    console.error(`${c.red}✗ this kit has no plugins/ folder (${dir}); reinstall kit${c.reset}`);
    return false;
  }
  if (sub === "install" || sub === "update") return change(sub, dir);
  if (sub !== undefined) throw Object.assign(new Error(USAGE), { code: "KIT_USAGE_ERROR" });
  const state = await readModState(runClaude);
  const bundled = bundledVersion(dir);
  if (hasFlag(process.argv, "--json"))
    console.log(JSON.stringify({ ...state, bundled, dir }, null, 2));
  else printState(state, dir, bundled);
  return true;
}
