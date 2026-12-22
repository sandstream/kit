/**
 * Who decides an ADR (ADR-0014 step 2).
 *
 * An ADR names its owner in frontmatter: `owner: keys`, `owner: [review, platform]`, or
 * `owner: person` for a decision that crosses all of kit. In a repository with an area list
 * (`contracts/areas.json`), `kit adr check` fails an accepted ADR that names no owner, or an owner
 * that is neither an area key nor `person`. Without the list nothing is asked, so a repository that
 * uses `kit adr` without areas keeps passing.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseAreas } from "./areas.js";
import type { Adr, AdrViolation } from "./adr.js";

/** The owner list: a bracket or block list if there is one, else one bare value. */
export function ownerOf(listed: string[], bare: string | undefined): string[] {
  if (listed.length > 0) return listed;
  return bare && !bare.startsWith("[") ? [bare] : [];
}

function finding(adrId: string, file: string, detail: string, message: string): AdrViolation {
  return { adrId, file, line: 1, rule: "require-pattern", detail, message, kind: "violation" };
}

/** The owner findings for the ADRs of the repository at `cwd`. */
export function ownerFindings(cwd: string, adrs: { adr: Adr; file: string }[]): AdrViolation[] {
  const areasFile = join(cwd, "contracts", "areas.json");
  if (!existsSync(areasFile)) return [];
  let keys: Set<string>;
  try {
    keys = new Set(
      parseAreas(JSON.parse(readFileSync(areasFile, "utf-8"))).map((area) => area.key),
    );
  } catch (error) {
    const message = `contracts/areas.json cannot be read: ${(error as Error).message}`;
    return [finding("ADR-0014", "contracts/areas.json", "areas", message)];
  }
  keys.add("person");
  return adrs
    .filter(({ adr }) => adr.status === "accepted")
    .flatMap(({ adr, file }) => {
      if (adr.owner.length === 0) {
        const message = `${adr.id} is accepted but names no owner: add owner: <area key> or owner: person (ADR-0014)`;
        return [finding(adr.id, file, "owner", message)];
      }
      return adr.owner
        .filter((owner) => !keys.has(owner))
        .map((owner) => {
          const message = `${adr.id} names owner ${owner}, which is not an area in contracts/areas.json or person`;
          return finding(adr.id, file, owner, message);
        });
    });
}
