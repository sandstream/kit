/**
 * `kit owner`: heartbeat receipts for owner agents (ADR-0014 step 4).
 *
 *   kit owner heartbeat <area> [--trigger <name>]   record that the owner agent of <area> ran
 *   kit owner status [--json]                        each owner agent, its last heartbeat and problems
 *
 * `heartbeat` writes `.kit/owners/<area>.json` and nothing else. `status` reads. Neither calls a
 * model or decides anything about a change.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue } from "../utils/flags.js";
import { parseAreas } from "../areas.js";
import { sanitizeDisplayText } from "../display-text.js";
import { countReviews, ownerProblems, readHeartbeat, writeHeartbeat } from "../owner-heartbeat.js";

const TRIGGER = /^[a-z0-9][a-z0-9-]{0,39}$/;

function usage(): void {
  console.log(`${c.bold}kit owner${c.reset}: heartbeat receipts for owner agents (ADR-0014)\n`);
  console.log("Usage:");
  console.log("  kit owner heartbeat <area> [--trigger <name>]   Record that the owner agent ran");
  console.log(
    "  kit owner status [--json]                       Each owner agent and its problems",
  );
}

function heartbeat(args: string[]): boolean {
  const key = args.find((arg, index) => !arg.startsWith("-") && args[index - 1] !== "--trigger");
  const trigger = flagValue(process.argv, "--trigger") ?? "manual";
  if (!key) {
    usage();
    return false;
  }
  if (!TRIGGER.test(trigger)) {
    console.error(
      "kit owner: --trigger takes a short name of lower-case letters, digits and dashes",
    );
    return false;
  }
  try {
    const beat = writeHeartbeat(process.cwd(), key, trigger);
    console.log(`kit owner: heartbeat for ${sanitizeDisplayText(key)} at ${beat.at} (${trigger})`);
    return true;
  } catch (err) {
    console.error(`kit owner: ${sanitizeDisplayText((err as Error).message)}`);
    return false;
  }
}

function status(args: string[]): boolean {
  const root = process.cwd();
  const file = join(root, "contracts", "areas.json");
  if (!existsSync(file)) {
    console.error("kit owner: this repository has no contracts/areas.json");
    return false;
  }
  const areas = parseAreas(JSON.parse(readFileSync(file, "utf8")));
  const now = new Date();
  const owners = areas
    .filter((area) => area.agent)
    .map((area) => ({
      area: area.key,
      agent: area.agent,
      heartbeat: readHeartbeat(root, area.key) ?? null,
      reviews: countReviews(root, area.key),
    }));
  const problems = ownerProblems(areas, (key) => readHeartbeat(root, key), now);
  if (hasFlag(args, "--json")) {
    console.log(JSON.stringify({ owners, problems }, null, 2));
    return true;
  }
  if (owners.length === 0) {
    console.log("No area has an owner agent yet (ADR-0014).");
    return true;
  }
  const t = sanitizeDisplayText;
  for (const owner of owners) {
    const last = owner.heartbeat
      ? `${t(owner.heartbeat.at)} (${t(owner.heartbeat.trigger)})`
      : "never";
    console.log(`${c.bold}${t(owner.area)}${c.reset}  last heartbeat: ${last}`);
    console.log(
      `  deputy: ${t(owner.agent!.deputy)}, confirmed: ${owner.agent!.confirmed}, reviews: ${owner.reviews}`,
    );
  }
  for (const problem of problems) console.log(`${c.yellow}!${c.reset} ${t(problem)}`);
  return true;
}

export async function cmdOwner(): Promise<boolean> {
  const args = process.argv.slice(3);
  const sub = args[0];
  if (sub === "heartbeat") return heartbeat(args.slice(1));
  if (sub === "status") return status(args.slice(1));
  usage();
  return hasFlag(args, "--help") || hasFlag(args, "-h");
}
