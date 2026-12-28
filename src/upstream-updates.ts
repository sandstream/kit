/**
 * Who else watches this project's packages. `kit upstream` looks up the services in its catalog and
 * the runtimes, not every package, so the report says which package files Dependabot or Renovate
 * covers, which nobody covers, and what those bots have open now. Read-only; nothing here prints.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { githubRepo } from "./triage-then-scan.js";
import { readRegularFileIfPresent } from "./upstream-safe-read.js";
import { type GhRun, runGh, stripControl, upstreamPosture } from "./upstream-sources.js";

export interface EcosystemCover {
  id: string;
  label: string;
  /** The bot that is set up to update it, or null when none is. */
  by: "Dependabot" | "Renovate" | null;
  /** Set when the bot is told to update development packages only. */
  developmentOnly?: true;
}

export interface UpdatePr {
  number: number;
  title: string;
  by: "Dependabot" | "Renovate";
  createdAt: string;
  url: string;
}

export interface UpdatesReport {
  ecosystems: EcosystemCover[];
  /** Open update pull requests, or null when they were not read (`reason` says why). */
  open: UpdatePr[] | null;
  reason?: string;
}

interface Ecosystem {
  id: string;
  label: string;
  files: RegExp;
  /** Dependabot's `package-ecosystem` names for it. */
  dependabot: string[];
}

const ECOSYSTEMS: Ecosystem[] = [
  { id: "npm", label: "npm", files: /^package\.json$/, dependabot: ["npm", "bun"] },
  {
    id: "pip",
    label: "Python",
    files: /^(?:requirements.*\.txt|pyproject\.toml|Pipfile)$/,
    dependabot: ["pip", "uv"],
  },
  { id: "composer", label: "Composer", files: /^composer\.json$/, dependabot: ["composer"] },
  { id: "gomod", label: "Go modules", files: /^go\.mod$/, dependabot: ["gomod"] },
  { id: "cargo", label: "Cargo", files: /^Cargo\.toml$/, dependabot: ["cargo"] },
  { id: "bundler", label: "Bundler", files: /^Gemfile$/, dependabot: ["bundler"] },
  { id: "docker", label: "Docker", files: /^Dockerfile/, dependabot: ["docker"] },
];
const ACTIONS = { id: "github-actions", label: "GitHub Actions" };
const RENOVATE_FILES = [
  "renovate.json",
  "renovate.json5",
  ".renovaterc",
  ".renovaterc.json",
  ".github/renovate.json",
  ".github/renovate.json5",
];
const BOTS: Record<string, UpdatePr["by"]> = {
  "dependabot[bot]": "Dependabot",
  "renovate[bot]": "Renovate",
};

function names(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

/** Each `package-ecosystem` in a Dependabot config, and whether it takes development packages only. */
export function dependabotEcosystems(yaml: string): Map<string, { developmentOnly: boolean }> {
  const out = new Map<string, { developmentOnly: boolean }>();
  const live = yaml.replace(/^\s*#.*$/gm, "");
  for (const block of live.split(/^(?=\s*-?\s*package-ecosystem:)/m)) {
    const id = /^\s*-?\s*package-ecosystem:\s*["']?([\w-]+)/.exec(block)?.[1];
    if (!id) continue;
    const allow = /^\s*allow:\s*\n((?:\s*-.*\n?|\s+(?:dependency|update)-.*\n?)*)/m.exec(
      block,
    )?.[1];
    const lines = (allow ?? "").split("\n").filter((l) => l.trim() !== "");
    const developmentOnly =
      lines.length > 0 && lines.every((l) => /dependency-type:\s*["']?development/.test(l));
    // Two entries for one ecosystem (two folders): the wider one decides.
    out.set(id, { developmentOnly: developmentOnly && (out.get(id)?.developmentOnly ?? true) });
  }
  return out;
}

/** The package files in the project's root folder, and which bot is set up to update each kind. */
export function ecosystemCover(root: string): EcosystemCover[] {
  const read = (path: string) => readRegularFileIfPresent(join(root, path));
  const config = read(".github/dependabot.yml") ?? read(".github/dependabot.yaml");
  const dependabot = dependabotEcosystems(config ?? "");
  const renovate = RENOVATE_FILES.some((path) => read(path) !== null);
  const cover = (id: string, label: string, keys: string[]): EcosystemCover => {
    const entry = keys.map((key) => dependabot.get(key)).find((e) => e !== undefined);
    if (renovate) return { id, label, by: "Renovate" };
    if (!entry) return { id, label, by: null };
    return {
      id,
      label,
      by: "Dependabot",
      ...(entry.developmentOnly ? { developmentOnly: true as const } : {}),
    };
  };
  const files = names(root);
  const out = ECOSYSTEMS.filter((e) => files.some((name) => e.files.test(name))).map((e) =>
    cover(e.id, e.label, e.dependabot),
  );
  if (names(join(root, ".github", "workflows")).some((name) => /\.ya?ml$/.test(name)))
    out.push(cover(ACTIONS.id, ACTIONS.label, [ACTIONS.id]));
  return out;
}

/** The bots' pull requests in a GitHub answer. Titles come from outside, so they are cleaned. */
export function parseUpdatePrs(payload: unknown): UpdatePr[] {
  if (!Array.isArray(payload)) throw new Error("unexpected GitHub answer");
  const out: UpdatePr[] = [];
  for (const raw of payload as Record<string, unknown>[]) {
    const by = BOTS[(raw?.user as { login?: string } | null)?.login ?? ""];
    if (!by || typeof raw.number !== "number") continue;
    const text = (value: unknown) => (typeof value === "string" ? stripControl(value) : "");
    out.push({
      number: raw.number,
      title: text(raw.title).slice(0, 160),
      by,
      createdAt: text(raw.created_at),
      url: text(raw.html_url),
    });
  }
  return out;
}

async function openUpdates(
  root: string,
  run: GhRun,
): Promise<Pick<UpdatesReport, "open" | "reason">> {
  let remote: string;
  try {
    remote = await run("git", ["-C", root, "config", "--get", "remote.origin.url"]);
  } catch {
    return { open: null, reason: "no git remote named origin" };
  }
  const repo = githubRepo(remote);
  if (!repo) return { open: null, reason: "origin is not a github.com address" };
  try {
    const path = `${["repos", repo.owner, repo.repo, "pulls"].join("/")}?state=open&per_page=100`;
    return { open: parseUpdatePrs(JSON.parse(await run("gh", ["api", path]))) };
  } catch {
    // gh's own message can hold a whole answer page; the way forward is the same for every cause.
    return { open: null, reason: "GitHub could not be read with gh (try: gh auth status)" };
  }
}

export async function buildUpdatesReport(
  root: string,
  deps: { run?: GhRun; posture?: Awaited<ReturnType<typeof upstreamPosture>> } = {},
): Promise<UpdatesReport> {
  const ecosystems = ecosystemCover(root);
  const posture = deps.posture ?? (await upstreamPosture());
  if (!posture.allowed) return { ecosystems, open: null, reason: posture.reason };
  return { ecosystems, ...(await openUpdates(root, deps.run ?? runGh)) };
}
