/**
 * Skills that a committed `skills-lock.json` says came from a website, for `kit agent-audit`.
 *
 * The Skills CLI records where each skill came from. A repository can be read, dated and triaged; a
 * website serves whatever it serves that day. The fake skills of kit-research
 * `leaderboardcoup-skills-sh-vs-kit` reached two real projects that way, and nothing in kit read the
 * file. The owner chose a warning.
 *
 * Format from vercel-labs/skills `cf40f6eb` (`LocalSkillLockEntry`): `skills.<name>.sourceType` is
 * `well-known` or `download` for a website. Only the host is printed, since a URL can carry a token.
 * Not read: the user-level lock file under the home directory. Read-only.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";

const LOCK = "skills-lock.json";
const NAME = "skills from a website";
const WEBSITE = new Set(["well-known", "download"]);
const MAX_SHOWN = 10;

function hostOf(entry: Record<string, unknown>): string {
  for (const value of [entry.sourceUrl, entry.source]) {
    const text = String(value ?? "");
    const url = /^https?:\/\//i.test(text) ? text : `https://${text}`;
    if (text && URL.canParse(url)) return new URL(url).host;
  }
  return "address not readable";
}

/** `name (host)` for each skill the lock file text says came from a website. Throws on bad JSON. */
export function websiteSkills(text: string): string[] {
  const skills = (JSON.parse(text) as { skills?: unknown } | null)?.skills;
  if (!skills || typeof skills !== "object") return [];
  return Object.entries(skills as Record<string, Record<string, unknown> | null>)
    .filter(([, entry]) => entry && WEBSITE.has(String(entry.sourceType)))
    .map(([name, entry]) => `${name} (${hostOf(entry!)})`)
    .sort();
}

/** The row for `cwd`'s lock file; none when there is no file or every skill has a repository. */
export function skillLockRows(cwd: string): SecurityCheckResult[] {
  const row = (detail: string, suggestion: string): SecurityCheckResult[] => [
    { category: "exposure", name: NAME, status: "warn", detail, files: [LOCK], suggestion },
  ];
  let found: string[];
  try {
    found = websiteSkills(readFileSync(join(cwd, LOCK), "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    return row(`${LOCK} is there and cannot be read`, `repair ${LOCK}, or restore it from git`);
  }
  if (found.length === 0) return [];
  const more = found.length > MAX_SHOWN ? `, +${found.length - MAX_SHOWN} more` : "";
  return row(
    `${found.length} skill(s) in ${LOCK} came from a website, not a repository: ${found.slice(0, MAX_SHOWN).join(", ")}${more}`,
    "read each skill's files, or `kit triage skill <folder>`, and install it from a repository where one exists",
  );
}
