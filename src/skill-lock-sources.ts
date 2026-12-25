/**
 * The sources `skills update` and a lock-file restore fetch, read from the Skills CLI's lock files:
 * `skills-lock.json` in the project, and `.skill-lock.json` under `$XDG_STATE_HOME/skills` or
 * `~/.agents` for the user. Format from vercel-labs/skills `cf40f6eb`.
 *
 * `skills update` fetches what the source serves now, so an earlier triage says nothing about it. A
 * lock file is text anyone with a commit can write: an entry is used only when its `source` and its
 * `sourceUrl` name the same GitHub repository. A website, another host, a lock that cannot be read and
 * no lock at all are refused (fail-closed).
 */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { ownerRepoArg } from "./install-gate-repos.js";
import type { SkillsCommand, SkillSource } from "./skill-sources.js";

type Entry = Record<string, unknown>;
export type LockSources = { sources: SkillSource[] } | { refused: string };

/** Installed from this machine: an update fetches nothing for them. */
const ON_DISK = new Set(["local", "node_modules"]);

const text = (value: unknown) => (typeof value === "string" ? value : "");
/** A lock file's own words, short and without control characters, for a refusal. */
const shown = (value: string) => value.replace(/[^\x20-\x7e]/g, "?").slice(0, 80);

export function globalLockPath(env: NodeJS.ProcessEnv = process.env, home = homedir()): string {
  return env.XDG_STATE_HOME
    ? join(env.XDG_STATE_HOME, "skills", ".skill-lock.json")
    : join(home, ".agents", ".skill-lock.json");
}

/** The skills of one lock file; null when the file is not there. Throws when it cannot be read. */
function lockEntries(path: string): [string, Entry][] | null {
  let body: string;
  try {
    body = readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  const skills = (JSON.parse(body) as { skills?: unknown } | null)?.skills;
  if (!skills || typeof skills !== "object") throw new Error("no skills in it");
  return Object.entries(skills as Record<string, Entry>).filter(
    ([, e]) => e && typeof e === "object",
  );
}

function entrySource(name: string, entry: Entry, command: SkillsCommand): SkillSource | null {
  const named = [text(entry.source), text(entry.sourceUrl)].filter(Boolean);
  const repos = new Set(named.map((s) => ownerRepoArg(s)?.toLowerCase()));
  const repo = named.length > 0 ? ownerRepoArg(named[0]!) : null;
  if (!repo || repos.size !== 1 || /^(?:well-known|download)$/.test(text(entry.sourceType))) {
    return null;
  }
  // A restore installs the locked commit; an update takes the newest of the locked branch.
  const ref = (command.kind === "restore" && text(entry.commit)) || text(entry.ref);
  return {
    repo,
    ...(ref ? { ref } : {}),
    ...(command.discover ? {} : { names: [text(entry.skillName) || name] }),
  };
}

function readLock(path: string, command: SkillsCommand): LockSources | null {
  let entries: [string, Entry][] | null;
  try {
    entries = lockEntries(path);
  } catch {
    return { refused: `${path} cannot be read` };
  }
  if (!entries) return null;
  const wanted = command.names.map((n) => n.toLowerCase());
  const sources: SkillSource[] = [];
  for (const [name, entry] of entries) {
    if (wanted.length > 0 && !wanted.includes(name.toLowerCase())) continue;
    if (ON_DISK.has(text(entry.sourceType))) continue;
    const source = entrySource(name, entry, command);
    if (!source) {
      const from = shown(text(entry.sourceUrl) || text(entry.source)).replace(/[?#].*$/, "");
      return {
        refused: `the skill "${shown(name)}" comes from ${from || "an unnamed source"}, which is not one GitHub repository kit can read`,
      };
    }
    sources.push(source);
  }
  return { sources };
}

/** Every source an update or a restore in `dir` fetches, or why kit cannot tell. */
export function lockSources(
  command: SkillsCommand,
  dir: string,
  globalLock = globalLockPath(),
): LockSources {
  // Without `-g` or `-p` the CLI chooses by version and by terminal, so both files are read.
  const both = command.global === command.project;
  const paths = [
    ...(both || command.project ? [join(dir, "skills-lock.json")] : []),
    ...(both || command.global ? [globalLock] : []),
  ];
  const sources: SkillSource[] = [];
  let found = false;
  for (const path of paths) {
    const read = readLock(path, command);
    if (!read) continue;
    if ("refused" in read) return read;
    found = true;
    sources.push(...read.sources);
  }
  return found ? { sources } : { refused: `there is no lock file at ${paths.join(" or ")}` };
}
