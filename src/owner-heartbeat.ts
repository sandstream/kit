/**
 * Heartbeat receipts for owner agents (ADR-0014 section 3, step 4 of its order of work).
 *
 * Each trigger that starts an owner agent writes a receipt with a time: `kit owner heartbeat
 * <area>`. A missing or old receipt is a finding, because an owner that stopped must not look like
 * an owner that found nothing. The person confirms each owner, and a confirmation older than 90 days
 * is a finding too.
 *
 * A heartbeat says that the owner ran, not what it decided. It lives in `.kit/owners/<area>.json`,
 * which git ignores, on the machine where the owner runs. It is not evidence for a merge: the review
 * receipt (`P1`) is. kit decides nothing here; it reads dates and compares them.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseAreas, type Area } from "./areas.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "owner heartbeats";
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** ADR-0014: the person confirms each owner at least this often. */
export const CONFIRM_DAYS = 90;
/** A clock a few minutes ahead is not a forged date. */
const FUTURE_SLACK = 5 * 60_000;

export interface Heartbeat {
  area: string;
  trigger: string;
  /** ISO time. */
  at: string;
}

export function heartbeatPath(root: string, key: string): string {
  return join(root, ".kit", "owners", `${key}.json`);
}

function readAreaList(root: string): Area[] | undefined {
  const file = join(root, "contracts", "areas.json");
  if (!existsSync(file)) return undefined;
  return parseAreas(JSON.parse(readFileSync(file, "utf8")));
}

/** The last heartbeat of an area, or undefined when there is none or it does not parse. */
export function readHeartbeat(root: string, key: string): Heartbeat | undefined {
  try {
    const raw = JSON.parse(readFileSync(heartbeatPath(root, key), "utf8")) as Partial<Heartbeat>;
    if (raw.area !== key || typeof raw.trigger !== "string" || typeof raw.at !== "string")
      return undefined;
    return Number.isNaN(Date.parse(raw.at))
      ? undefined
      : { area: key, trigger: raw.trigger, at: raw.at };
  } catch {
    return undefined;
  }
}

/** Record that the owner agent of `key` ran. Refuses an area without an owner agent. */
export function writeHeartbeat(
  root: string,
  key: string,
  trigger: string,
  now = new Date(),
): Heartbeat {
  const areas = readAreaList(root);
  if (!areas) throw new Error("this repository has no contracts/areas.json");
  const area = areas.find((candidate) => candidate.key === key);
  if (!area) throw new Error(`no area ${key}; the areas are ${areas.map((a) => a.key).join(", ")}`);
  if (!area.agent) throw new Error(`area ${key} has no owner agent in contracts/areas.json`);
  const beat: Heartbeat = { area: key, trigger, at: now.toISOString() };
  const file = heartbeatPath(root, key);
  mkdirSync(join(root, ".kit", "owners"), { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(beat, null, 2) + "\n");
  renameSync(temp, file);
  return beat;
}

/** What is wrong with each owner agent, one line per problem. Areas without an agent are skipped. */
export function ownerProblems(
  areas: Area[],
  lastBeat: (key: string) => Heartbeat | undefined,
  now: Date,
): string[] {
  const problems: string[] = [];
  for (const area of areas) {
    const agent = area.agent;
    if (!agent) continue;
    const beat = lastBeat(area.key);
    if (!beat) {
      problems.push(`${area.key}: no heartbeat; the owner agent has never reported`);
    } else {
      const age = now.getTime() - Date.parse(beat.at);
      if (age < -FUTURE_SLACK) {
        problems.push(`${area.key}: last heartbeat is dated in the future (${beat.at})`);
      } else if (age > agent.heartbeat_hours * HOUR) {
        const hours = Math.floor(age / HOUR);
        problems.push(
          `${area.key}: last heartbeat ${hours} h ago, older than ${agent.heartbeat_hours} h`,
        );
      }
    }
    const confirmedAge = now.getTime() - Date.parse(`${agent.confirmed}T00:00:00Z`);
    if (confirmedAge > CONFIRM_DAYS * DAY) {
      problems.push(
        `${area.key}: the person last confirmed the owner on ${agent.confirmed}, more than ${CONFIRM_DAYS} days ago`,
      );
    }
  }
  return problems;
}

/** The `owner heartbeats` row of `kit check`. */
export function checkOwnerHeartbeats(root: string, now = new Date()): SecurityCheckResult {
  const base = { category: "governance" as const, name: NAME };
  let areas: Area[] | undefined;
  try {
    areas = readAreaList(root);
  } catch (err) {
    return { ...base, status: "warn", detail: `contracts/areas.json: ${(err as Error).message}` };
  }
  if (!areas) return { ...base, status: "skip", detail: "no contracts/areas.json (ADR-0014)" };
  const owned = areas.filter((area) => area.agent);
  if (owned.length === 0) {
    return { ...base, status: "pass", detail: "no area has an owner agent yet (ADR-0014)" };
  }
  const problems = ownerProblems(areas, (key) => readHeartbeat(root, key), now);
  if (problems.length === 0) {
    const keys = owned.map((area) => area.key).join(", ");
    return { ...base, status: "pass", detail: `owner agents report on time: ${keys}` };
  }
  return {
    ...base,
    status: "warn",
    detail: problems.join("; "),
    suggestion:
      "Start the owner agent, or have the person confirm it again (agent.confirmed in contracts/areas.json). " +
      "The owner records each run with `kit owner heartbeat <area>`.",
  };
}
