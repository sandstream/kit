/**
 * The areas of kit (ADR-0014 section 1) and the source files each one owns.
 *
 * `contracts/areas.json` lists, per area, exact paths and path prefixes. A file's area is the area
 * of its exact entry, or else the area of its longest matching prefix, so a file is never in two
 * areas. A prefix alone cannot place every file: about 90 files are named `check-*` and belong to
 * different areas, so those files have exact entries.
 *
 * Paths in the list use `/`, as git prints them. This module reads the list; it decides nothing.
 */
import { readdirSync } from "node:fs";
import { join, posix, sep } from "node:path";

export interface Area {
  id: number;
  key: string;
  name: string;
  adrs: string[];
  /** `person` until the person names an owner agent for the area (ADR-0014 section 3). */
  owner: string;
  prefix: string[];
  exact: string[];
  /** The owner agent, once the person names one (ADR-0014 section 3). */
  agent?: OwnerAgent;
}

/** An owner agent: who stands in for it, when the person last confirmed it, how often it reports. */
export interface OwnerAgent {
  deputy: string;
  /** YYYY-MM-DD. */
  confirmed: string;
  /** A heartbeat older than this many hours is a finding. */
  heartbeat_hours: number;
}

const AREA_KEYS = ["id", "key", "name", "adrs", "owner", "prefix", "exact", "agent"];
/** An area key names a file (`.kit/owners/<key>.json`), so it is a short slug. */
export const AREA_KEY = /^[a-z][a-z0-9-]{0,39}$/;
const AGENT_KEYS = ["deputy", "confirmed", "heartbeat_hours"];

function parseAgent(raw: unknown, where: string): OwnerAgent {
  const agent = raw as Record<string, unknown> | null;
  if (!agent || typeof agent !== "object" || Array.isArray(agent))
    throw new Error(`${where}.agent must be an object`);
  for (const field of Object.keys(agent)) {
    if (!AGENT_KEYS.includes(field)) throw new Error(`${where}.agent: unknown field ${field}`);
  }
  if (typeof agent.deputy !== "string" || agent.deputy === "")
    throw new Error(`${where}.agent: deputy is missing`);
  const confirmed = agent.confirmed;
  if (
    typeof confirmed !== "string" ||
    !/^\d{4}-\d{2}-\d{2}$/.test(confirmed) ||
    Number.isNaN(Date.parse(`${confirmed}T00:00:00Z`))
  )
    throw new Error(`${where}.agent: confirmed must be a date as YYYY-MM-DD`);
  const hours = agent.heartbeat_hours;
  if (typeof hours !== "number" || !Number.isInteger(hours) || hours < 1)
    throw new Error(`${where}.agent: heartbeat_hours must be a whole number of hours, 1 or more`);
  return { deputy: agent.deputy, confirmed, heartbeat_hours: hours };
}

function stringList(value: unknown, where: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw new Error(`${where} must be a list of strings`);
  }
  return value as string[];
}

/** Read the parsed `contracts/areas.json`. Throws on a missing or unknown field. */
export function parseAreas(doc: unknown): Area[] {
  const list = (doc as { areas?: unknown } | null)?.areas;
  if (!Array.isArray(list)) throw new Error("areas must be a list");
  return list.map((raw: Record<string, unknown>, index) => {
    const where = `areas[${index}]`;
    for (const field of Object.keys(raw)) {
      if (!AREA_KEYS.includes(field)) throw new Error(`${where}: unknown field ${field}`);
    }
    for (const field of ["key", "name", "owner"]) {
      if (typeof raw[field] !== "string" || raw[field] === "")
        throw new Error(`${where}: ${field} is missing`);
    }
    if (typeof raw.id !== "number") throw new Error(`${where}: id is missing`);
    if (!AREA_KEY.test(raw.key as string))
      throw new Error(`${where}: key must be lower-case letters, digits and dashes`);
    return {
      id: raw.id,
      key: raw.key as string,
      name: raw.name as string,
      adrs: stringList(raw.adrs, `${where}.adrs`),
      owner: raw.owner as string,
      prefix: stringList(raw.prefix, `${where}.prefix`),
      exact: stringList(raw.exact, `${where}.exact`),
      ...(raw.agent === undefined ? {} : { agent: parseAgent(raw.agent, where) }),
    };
  });
}

function longestPrefix(areas: Area[], path: string): { area: Area; prefix: string } | undefined {
  let best: { area: Area; prefix: string } | undefined;
  for (const area of areas) {
    for (const prefix of area.prefix) {
      if (path.startsWith(prefix) && (!best || prefix.length > best.prefix.length))
        best = { area, prefix };
    }
  }
  return best;
}

/** The area that owns `path` (a `/`-separated repository path), or undefined. */
export function areaOf(areas: Area[], path: string): Area | undefined {
  return areas.find((area) => area.exact.includes(path)) ?? longestPrefix(areas, path)?.area;
}

/** A source file the list must place: TypeScript under `src/`, not a test or a declaration. */
export function isAreaSourceFile(path: string): boolean {
  return path.endsWith(".ts") && !/\.(test|test-support|d)\.ts$/.test(path);
}

/** Every source file under `<root>/src`, as a `/`-separated path from the root, sorted. */
export function listAreaSourceFiles(root: string): string[] {
  const entries = readdirSync(join(root, "src"), { recursive: true, encoding: "utf8" });
  return entries
    .map((entry) => posix.join("src", ...entry.split(sep)))
    .filter(isAreaSourceFile)
    .sort();
}

function listedTwice(areas: Area[], field: "prefix" | "exact"): string[] {
  const owners = new Map<string, string[]>();
  for (const area of areas) {
    for (const entry of area[field]) owners.set(entry, [...(owners.get(entry) ?? []), area.key]);
  }
  return [...owners]
    .filter(([, keys]) => keys.length > 1)
    .map(([entry, keys]) => `${field} ${entry} is listed in ${keys.join(" and ")}`);
}

/**
 * What is wrong with the list for these files: a file with no area, an entry listed twice, an
 * entry that matches no file, and an exact entry that only repeats its own area's prefix.
 */
export function areaProblems(areas: Area[], files: string[]): string[] {
  const problems = [...listedTwice(areas, "prefix"), ...listedTwice(areas, "exact")];
  for (const file of files) {
    if (!areaOf(areas, file)) problems.push(`${file} has no area`);
  }
  for (const area of areas) {
    for (const prefix of area.prefix) {
      if (!files.some((file) => file.startsWith(prefix))) {
        problems.push(`${area.key}: prefix ${prefix} matches no source file`);
      }
    }
    for (const path of area.exact) {
      if (!files.includes(path)) problems.push(`${area.key}: exact ${path} matches no source file`);
      else if (longestPrefix(areas, path)?.area === area)
        problems.push(`${area.key}: exact ${path} repeats its prefix`);
    }
  }
  return problems;
}
