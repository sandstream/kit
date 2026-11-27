import { join } from "node:path";
import { parse } from "smol-toml";
import { KIT_FILE } from "../cli-shared.js";
import { readRegularFileIfPresent } from "../upstream-safe-read.js";
import { resolveAirGap } from "./config.js";

const AIR_GAP = "Package advisory checks are unavailable in air-gap mode.";
const UNVERIFIED = "Could not verify the local air-gap setting.";
export type AirGapRefusal = typeof AIR_GAP | typeof UNVERIFIED;

function readAirGapEnabled(root: string): boolean | undefined {
  const source = readRegularFileIfPresent(join(root, KIT_FILE));
  if (source === null) return undefined;
  const { air_gap: posture } = parse(source);
  if (posture === undefined) return undefined;
  if (
    posture === null ||
    typeof posture !== "object" ||
    Array.isArray(posture) ||
    posture instanceof Date
  ) {
    throw new Error(UNVERIFIED);
  }
  const { enabled } = posture;
  if (enabled !== undefined && typeof enabled !== "boolean") throw new Error(UNVERIFIED);
  return enabled;
}

/** Check the supplied project before starting a package advisory request. */
export function localAirGapRefusal(
  root: string,
  env: NodeJS.ProcessEnv = process.env,
  inherited = false,
): AirGapRefusal | undefined {
  if (inherited || resolveAirGap(undefined, env).enabled) return AIR_GAP;
  try {
    return readAirGapEnabled(root) === true ? AIR_GAP : undefined;
  } catch {
    return UNVERIFIED;
  }
}
