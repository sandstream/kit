/**
 * What a Skills CLI command line fetches: `skills add <source>`, `skills update`, a restore from the
 * lock file. Pure parsing; `install-gate-skills.ts` decides, `skill-source-triage.ts` reads the files.
 *
 * From vercel-labs/skills `cf40f6eb` (2026-12-23): `add`, `a`, `install`, `i` and `use` take a source;
 * `install` and `i` without one, and `experimental_install`, restore `skills-lock.json`; `update` and
 * `upgrade` fetch each locked skill again. `check` reports and writes nothing, and `sync` copies from
 * `node_modules`, which the package gate covers.
 */
import { ownerRepoArg, repoSourceArg } from "./install-gate-repos.js";
import type { InstallProbe } from "./install-gate.js";

/**
 * The Skills CLI's name options (skills 1.10 `ADD_OPTIONS`): `--skill`/`-s`, `--agent`/`-a` and
 * `--subagent` take a list of names, `--rename` and `--metadata` one value. None is a source, so
 * `npx skills add owner/repo --skill '*'` must triage `owner/repo`, not refuse `*`.
 */
const SKILLS_LIST_FLAGS = new Set(["--skill", "-s", "--agent", "-a", "--subagent"]);
const SKILLS_VALUE_FLAGS = new Set(["--rename", "--metadata"]);
const SKILLS_SHORT_LISTS = new Set(["s", "a"]);
/** A name or name glob: no path, host or shell expansion, so never a repository. */
const SKILL_NAME_WORD = /^[\w*?][\w*?.-]*$/;

/** How a Skills CLI option token is read: its value inline, in the next token, or none. */
function skillsOption(tok: string): { list: boolean; next: boolean } | null {
  if (tok.startsWith("--")) {
    const flag = tok.split("=", 1)[0];
    const list = SKILLS_LIST_FLAGS.has(flag);
    if (!list && !SKILLS_VALUE_FLAGS.has(flag)) return null;
    return { list, next: !tok.includes("=") };
  }
  // A short group (`-gys`) gives the rest of the token to the first option that takes a value.
  for (let i = 1; i < tok.length; i++) {
    if (SKILLS_SHORT_LISTS.has(tok[i])) return { list: true, next: i === tok.length - 1 };
  }
  return null;
}

/**
 * The words of a Skills CLI command line that can name a source. A name option's first value is
 * never one. skills 1.10 also reads the words after a list option as names; a later word is
 * skipped only when it is a bare name, because another version may read it as the source.
 */
function skillsCliSourceWords(args: readonly string[]): string[] {
  const words: string[] = [];
  let names = false;
  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok === "--") return [...words, ...args.slice(i + 1)];
    const option = tok.startsWith("-") ? skillsOption(tok) : null;
    if (option) {
      if (option.next) i++;
      names = option.list && option.next;
    } else if (tok.startsWith("-")) {
      names = false;
    } else if (!(names && SKILL_NAME_WORD.test(tok))) {
      words.push(tok);
    }
  }
  return words;
}

/** One GitHub repository of skills, and which part of it is installed. */
export interface SkillSource {
  repo: string;
  /** Branch, tag or commit; the default branch without one. */
  ref?: string;
  /** Folder in the repository the URL names. */
  path?: string;
  /** Skill names the command picks; every skill without them. */
  names?: string[];
}

export interface SkillsCommand {
  kind: "add" | "update" | "restore";
  sources: SkillSource[];
  /** `update <name>…`: the skills named, none for all of them. */
  names: string[];
  global: boolean;
  project: boolean;
  /** `update --discover` also adds skills the lock file does not name. */
  discover: boolean;
}

const TAKES_SOURCE = new Set(["add", "a", "install", "i", "use"]);
const RESTORES = new Set(["install", "i", "experimental_install"]);
const UPDATES = new Set(["update", "upgrade"]);

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** The repository, ref and folder of a source word; null when it is not a GitHub repository. */
export function skillSource(word: string, names: readonly string[] = []): SkillSource | null {
  const repo = ownerRepoArg(word);
  if (!repo) return null;
  const tree = /github\.com\/[^/]+\/[^/]+\/tree\/([^/]+)(?:\/(.+?))?\/?$/i.exec(word);
  return {
    repo,
    ...(tree ? { ref: decoded(tree[1]!) } : {}),
    ...(tree?.[2] ? { path: decoded(tree[2]) } : {}),
    ...(names.length > 0 ? { names: [...names] } : {}),
  };
}

/** The values of `--skill` and `-s`: the option's own value and the words up to the next option. */
function pickedSkills(args: readonly string[]): string[] {
  const names: string[] = [];
  let open = false;
  for (const arg of args) {
    if (!arg.startsWith("-")) {
      if (open) names.push(arg);
      continue;
    }
    const inline = /^--skill=(.*)$/.exec(arg);
    if (inline) names.push(inline[1]!);
    // `-gys name`: the last letter of a short group takes the value.
    open = arg === "--skill" || /^-[a-z]*s$/i.test(arg);
  }
  return names;
}

const has = (args: readonly string[], long: string, short: string) =>
  args.some((a) => a === long || new RegExp(`^-[a-z]*${short}[a-z]*$`).test(a));

/** What the Skills CLI arguments fetch, or null when the command fetches nothing. */
export function skillsCommand(args: readonly string[]): SkillsCommand | null {
  const [verb = "", ...words] = skillsCliSourceWords(args);
  const command = (kind: SkillsCommand["kind"], rest: Partial<SkillsCommand>): SkillsCommand => ({
    kind,
    sources: [],
    names: [],
    global: has(args, "--global", "g"),
    project: has(args, "--project", "p"),
    discover: args.includes("--discover"),
    ...rest,
  });
  if (UPDATES.has(verb)) {
    // `--source <repo>` narrows an update; every locked source is read all the same.
    return command("update", { names: words.filter((w) => !/[/:]/.test(w)) });
  }
  if (RESTORES.has(verb) && words.length === 0) return command("restore", { project: true });
  if (!TAKES_SOURCE.has(verb)) return null;
  const picked = pickedSkills(args);
  return command("add", {
    sources: words.map((w) => skillSource(w, picked)).filter((s): s is SkillSource => s !== null),
  });
}

/** One entry per repository and ref: names are joined, and a source without names takes them all. */
export function mergeSources(sources: readonly SkillSource[]): SkillSource[] {
  const merged = new Map<string, SkillSource>();
  for (const source of sources) {
    const key = JSON.stringify([source.repo.toLowerCase(), source.ref, source.path]);
    const known = merged.get(key);
    if (!known) merged.set(key, { ...source });
    else if (known.names && source.names)
      known.names = [...new Set([...known.names, ...source.names])];
    else delete known.names;
  }
  return [...merged.values()];
}

/** `owner/repo`, with `#ref` and the folder when the source names them. */
export function sourceLabel({ repo, ref, path }: SkillSource): string {
  return `${repo}${ref ? `#${ref}` : ""}${path ? ` (${path})` : ""}`;
}

/**
 * `skills add <source>` with the Skills CLI installed globally, the same install as `npx skills add`.
 * It takes a GitHub repository or any website with a catalogue, which is how the LeaderboardCoup
 * skills were served (kit-research `leaderboardcoup-skills-sh-vs-kit`). `skills update` and a restore
 * from the lock file fetch too.
 */
export function skillsCliInstall(tokens: readonly string[], probe: InstallProbe): boolean {
  if (tokens[0] !== "skills" || !noteSkillsCommand(tokens.slice(1), probe)) return false;
  probe.isInstall = true;
  return true;
}

/** Record the sources of a Skills CLI command; false when the command fetches nothing. */
export function noteSkillsCommand(args: readonly string[], probe: InstallProbe): boolean {
  const command = skillsCommand(args);
  if (!command) return false;
  probe.skills = [...(probe.skills ?? []), command];
  if (command.kind === "add") noteSkillsWords(args, probe);
  return true;
}

/** Triage or refuse each word of a Skills CLI command line that names a source. */
export function noteSkillsWords(args: readonly string[], probe: InstallProbe): void {
  for (const word of skillsCliSourceWords(args)) {
    const source = repoSourceArg(word);
    if (source && "ref" in source) probe.refs.push(source.ref);
    if (source && "unverifiable" in source) probe.unverifiable.push(source.unverifiable);
  }
}
