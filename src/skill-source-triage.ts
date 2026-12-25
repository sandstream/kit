/**
 * Reads the skills of a repository before the Skills CLI installs them.
 *
 * `npx skills add owner/repo` was triaged on the repository's metadata alone (age, stars, licence), so
 * a well-aged repository with a hostile skill passed (kit-research `leaderboardcoup-skills-sh-vs-kit`).
 * Here kit fetches the one commit the command would install, without hooks or a password prompt,
 * copies the skill folders into a temporary pack, and runs `kit triage skill` on it. Nothing from the
 * repository is run, and the copy is deleted.
 *
 * Symbolic links are checked out as text, then followed inside the repository only, because the Skills
 * CLI installs what they point at. A link that leaves the repository, a repository that cannot be
 * fetched and one without skills are refused.
 *
 * Declared limit: the CLI fetches again after the gate, so a push in between is not read.
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, posix } from "node:path";
import { governedGitEnv } from "./git-config-source.js";
import { sourceLabel, type SkillSource } from "./skill-sources.js";
import { firstLine, type GateDeps, type GateVerdict } from "./triage-gate.js";
import { warningsField } from "./triage-warnings.js";

const FETCH_TIMEOUT_MS = 45_000;
const MAX_SKILLS = 600;
/** `kit triage skill` reads this many skills of one pack. */
const PACK = 200;
const MAX_FILES = 20_000;
const MAX_LINKS = 8;
const REF = /^\w[\w./+-]*$/;

function git(args: string[], cwd: string): string {
  const env = {
    // A git hook exports GIT_DIR, which would point every step at the caller's own repository.
    ...governedGitEnv(),
    GCM_INTERACTIVE: "never",
    GIT_LFS_SKIP_SMUDGE: "1",
  };
  const run = spawnSync("git", args, {
    cwd,
    env,
    encoding: "utf8",
    timeout: FETCH_TIMEOUT_MS,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.status === 0) return run.stdout;
  const late = (run.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT";
  const why = late ? "it took too long" : (run.stderr ?? "").trim().split("\n").at(-1);
  throw new Error(`could not fetch it (${why || "git failed"})`);
}

/** Checks one commit out into `dir`, with hooks, symbolic links and submodules off; throws the reason. */
function fetchGithub(source: SkillSource, dir: string): void {
  const ref = source.ref ?? "HEAD";
  if (!REF.test(ref)) throw new Error("its branch or tag name cannot be read");
  // An empty folder of kit's own: no hook, on every platform.
  const hooks = join(dirname(dir), "no-hooks");
  mkdirSync(hooks);
  const safe = ["core.symlinks=false", "core.fsmonitor=false", `core.hooksPath=${hooks}`].flatMap(
    (setting) => ["-c", setting],
  );
  git(["init", "--quiet", "--template="], dir);
  const url = `https://github.com/${source.repo}.git`;
  git([...safe, "fetch", "--quiet", "--depth", "1", "--no-tags", "--", url, ref], dir);
  git([...safe, "checkout", "--quiet", "--force", "FETCH_HEAD", "--", "."], dir);
}

/** Every link in the checkout: its path and its target, both with `/`. */
function checkoutLinks(dir: string): Map<string, string> {
  const links = new Map<string, string>();
  for (const line of git(["ls-files", "--stage", "-z"], dir).split("\0")) {
    const link = /^120000 \S+ \d\t([\s\S]+)$/.exec(line);
    if (link) links.set(link[1]!, readFileSync(join(dir, link[1]!), "utf8"));
  }
  return links;
}

/** Copies skill folders out of a checkout, following its links inside the repository. */
class SkillCopier {
  private files = 0;
  constructor(
    private readonly root: string,
    private readonly links: ReadonlyMap<string, string>,
  ) {}

  /** `path` with each link on the way replaced by its target. */
  private real(path: string): string {
    let current = posix.normalize(path);
    for (let hop = 0; hop <= MAX_LINKS; hop++) {
      const parts = current.split("/");
      const at = parts.findIndex((_, i) => this.links.has(parts.slice(0, i + 1).join("/")));
      if (at < 0) return current;
      const link = parts.slice(0, at + 1).join("/");
      const target = this.links.get(link)!;
      const next = posix.join(posix.dirname(link), target, ...parts.slice(at + 1));
      if (/^[\\/]|^[a-z]:/i.test(target) || next === ".." || next.startsWith("../")) {
        throw new Error(`${link} links to a file outside the repository`);
      }
      current = next;
    }
    throw new Error(`${path} is a chain of links`);
  }

  copy(from: string, to: string, skip: ReadonlySet<string>, depth = 0): void {
    const path = this.real(from);
    const full = join(this.root, path);
    const stat = statSync(full, { throwIfNoEntry: false });
    if (!stat) return; // a broken link installs nothing
    if (++this.files > MAX_FILES || depth > 64) throw new Error("it is too large to read");
    if (!stat.isDirectory()) return copyFileSync(full, to);
    mkdirSync(to, { recursive: true });
    for (const entry of readdirSync(full)) {
      const child = posix.join(path, entry);
      if (entry !== ".git" && !skip.has(child)) this.copy(child, join(to, entry), skip, depth + 1);
    }
  }
}

interface Skill {
  /** Folder in the repository, "." for its root. */
  path: string;
  name: string;
}

/** Every folder with a SKILL.md, at any depth. */
function findSkills(root: string, repo: string, path = ".", found: Skill[] = []): Skill[] {
  for (const entry of readdirSync(join(root, path), { withFileTypes: true })) {
    const child = posix.join(path, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== ".git" && entry.name !== "node_modules") {
        findSkills(root, repo, child, found);
      }
    } else if (entry.name === "SKILL.md") {
      const head = readFileSync(join(root, child), "utf8").slice(0, 4000);
      const name = /^name:\s*["']?([^"'\n\r]+?)["']?\s*$/m.exec(head)?.[1];
      const folder = path === "." ? basename(repo) : posix.basename(path);
      found.push({ path, name: name ?? folder });
    }
  }
  return found;
}

/** The skills the command picks. A name that matches none makes it all of them. */
export function pickSkills(skills: readonly Skill[], source: SkillSource): Skill[] {
  const folder = source.path && posix.normalize(source.path);
  const under = skills.filter((s) => s.path === folder || s.path.startsWith(`${folder}/`));
  const pool = under.length > 0 ? under : [...skills];
  const picked = new Set<Skill>();
  for (const wanted of source.names ?? []) {
    const name = wanted.toLowerCase();
    const matches = pool.filter(
      (s) => s.name.toLowerCase() === name || posix.basename(s.path).toLowerCase() === name,
    );
    if (matches.length === 0) return pool;
    matches.forEach((s) => picked.add(s));
  }
  return picked.size > 0 ? [...picked] : pool;
}

/** Lays the picked skills out as packs of at most `PACK` and returns the packs' folders. */
function stagePacks(root: string, stage: string, repo: string, skills: readonly Skill[]): string[] {
  const copier = new SkillCopier(root, checkoutLinks(root));
  const skip = new Set(skills.map((s) => s.path));
  const packs: string[] = [];
  const taken = new Set<string>();
  skills.forEach((skill, i) => {
    if (i % PACK === 0) {
      packs.push(join(stage, `pack-${packs.length + 1}`));
      taken.clear();
    }
    // The root skill's folder is the repository: the CLI names it after the skill.
    const own = skill.path === "." ? skill.name : posix.basename(skill.path);
    const name = /^\w[\w.-]*$/.test(own) ? own : basename(repo);
    // Two skills may share a name: the second keeps it, one level down.
    const twice = taken.has(name.toLowerCase());
    taken.add(name.toLowerCase());
    const to = join(packs.at(-1)!, ...(twice ? [`copy-${i}`] : []), name);
    mkdirSync(dirname(to), { recursive: true });
    copier.copy(skill.path, to, skip);
  });
  return packs;
}

/** Fetches `source` and triages the skills it installs. */
export async function triageSkillSource(
  source: SkillSource,
  runTriage: GateDeps["runTriage"],
): Promise<GateVerdict> {
  const label = sourceLabel(source);
  const base = { tool: `skills:${label}`, triageType: "skill" as const, triageTarget: label };
  const blocked = (why: string): GateVerdict => ({
    ...base,
    decision: "blocked",
    reason: `the skills of ${label} ${why}`,
  });
  const tmp = mkdtempSync(join(tmpdir(), "kit-skills-"));
  try {
    const root = join(tmp, "repo");
    mkdirSync(root);
    fetchGithub(source, root);
    const skills = pickSkills(findSkills(root, source.repo), source);
    if (skills.length === 0) return blocked("cannot be read: it has no SKILL.md");
    if (skills.length > MAX_SKILLS) {
      return blocked(`are too many to read (${skills.length}, at most ${MAX_SKILLS})`);
    }
    let output = "";
    for (const pack of stagePacks(root, join(tmp, "stage"), source.repo, skills)) {
      const result = await runTriage("skill", pack);
      if (!result.passed) {
        const others =
          skills.length > 1 ? "; to install others, name them with `--skill <name>`" : "";
        return blocked(`did not pass triage: ${firstLine(result.output)}${others}`);
      }
      output += result.output;
    }
    return {
      ...base,
      decision: "pass",
      reason: `read ${skills.length} skill(s) of ${label}`,
      ...warningsField(output),
    };
  } catch (error) {
    return blocked(`cannot be read: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
  }
}
