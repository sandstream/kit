/**
 * kit ships its Claude Code mod, kit-health, in the npm package (`plugins/`). The folder is a
 * plugin marketplace named `kit`, so Claude Code installs the mod from the kit that is installed,
 * and the mod and the kit commands it runs always have the same version. `kit upgrade --self` runs
 * `kit mod update`, so a new kit brings its mod with it.
 *
 * This module reads what Claude Code has installed (`claude plugin list --json`, `claude plugin
 * marketplace list --json`) and plans the `claude plugin` commands; it decides nothing a model
 * would judge. Before 7.9.1 the mod came from its own repository as `kit-health@kit-health`.
 */
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const MOD_MARKETPLACE = "kit";
export const MOD_ID = `kit-health@${MOD_MARKETPLACE}`;
/** The id of the mod installed from its own repository, before kit shipped it. */
export const LEGACY_MOD_ID = "kit-health@kit-health";

/** Runs `claude` with these arguments. */
export type ClaudeRunner = (args: string[]) => Promise<ExecResult>;

/** One installed plugin, as `claude plugin list --json` prints it. */
interface InstalledPlugin {
  id: string;
  version?: string;
  enabled?: boolean;
}

/** One marketplace, as `claude plugin marketplace list --json` prints it. */
interface Marketplace {
  name: string;
  path?: string;
  installLocation?: string;
}

/** What Claude Code has installed, as far as the mod is concerned. */
export interface ModState {
  /** False when `claude` did not run: nothing else in the state is known. */
  claude: boolean;
  /** The folder the `kit` marketplace reads from, or null when it is not added. */
  marketplace: string | null;
  /** The installed version of kit-health@kit, or null when it is not installed. */
  installed: string | null;
  /** True when kit-health@kit-health, from the mod's own repository, is installed. */
  legacy: boolean;
}

/** The `plugins/` folder of the installed kit package. */
export function bundledMarketplaceDir(): string {
  return fileURLToPath(new URL("../plugins", import.meta.url));
}

function parseList<T>(r: ExecResult): T[] | null {
  if (!r.ok) return null;
  try {
    const value: unknown = JSON.parse(r.stdout);
    return Array.isArray(value) ? (value as T[]) : null;
  } catch {
    return null;
  }
}

/** Reads the mod's state from Claude Code. */
export async function readModState(run: ClaudeRunner): Promise<ModState> {
  const markets = parseList<Marketplace>(await run(["plugin", "marketplace", "list", "--json"]));
  const plugins = parseList<InstalledPlugin>(await run(["plugin", "list", "--json"]));
  if (!markets || !plugins)
    return { claude: false, marketplace: null, installed: null, legacy: false };
  const market = markets.find((m) => m.name === MOD_MARKETPLACE);
  const mod = plugins.find((p) => p.id === MOD_ID);
  return {
    claude: true,
    marketplace: market ? (market.path ?? market.installLocation ?? "") : null,
    installed: mod ? (mod.version ?? "unknown") : null,
    legacy: plugins.some((p) => p.id === LEGACY_MOD_ID),
  };
}

const samePath = (a: string, b: string): boolean => resolve(a) === resolve(b);

/** The commands that point the `kit` marketplace at `dir`. */
function marketplaceSteps(state: ModState, dir: string): string[][] {
  const add = ["plugin", "marketplace", "add", dir];
  if (state.marketplace === null) return [add];
  if (!samePath(state.marketplace, dir))
    return [["plugin", "marketplace", "remove", MOD_MARKETPLACE], add];
  return [["plugin", "marketplace", "update", MOD_MARKETPLACE]];
}

/**
 * The `claude` commands that install (`install`) or refresh (`update`) the mod from `dir`. An
 * update touches nothing when the mod is not installed: kit never installs it unasked. An install
 * removes the copy from the mod's own repository after the new one is in, so one copy runs.
 */
export function modSteps(state: ModState, dir: string, mode: "install" | "update"): string[][] {
  if (!state.claude) return [];
  if (mode === "update" && state.installed === null) return [];
  const steps = marketplaceSteps(state, dir);
  if (state.installed === null) steps.push(["plugin", "install", MOD_ID, "--scope", "user"]);
  else steps.push(["plugin", "update", MOD_ID]);
  if (mode === "install" && state.legacy) steps.push(["plugin", "uninstall", LEGACY_MOD_ID]);
  return steps;
}

/** True when `dir` holds the marketplace manifest, as it does in a published kit. */
export function hasBundledMarketplace(dir: string): boolean {
  return existsSync(resolve(dir, ".claude-plugin", "marketplace.json"));
}
